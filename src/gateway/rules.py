"""L1 rules: normalization, HMAC matcher for exact register identifiers, credential patterns, and the
admin's custom patterns.

- An alias hit forces the decoder (the encoder is skipped). Alias-only leaks were left out of encoder training as
  "the rules layer's job", so the encoder must not be the one to clear them.
- A credential hit is a policy input (L4 `credential_action`).
- Custom patterns (policy `patterns`, edited on the Policy page): regular expressions in
  RE2 syntax, matched in linear time (no backreferences or lookarounds), so a pattern can't stall the service. On a
  hit a pattern either forces the decoder (`decoder`, like an alias) or sets a minimum action (`warn`, `route_safe`,
  `block`; L4 takes the stricter of it and the models' outcome). It can name a register entry, recorded with the
  decision. Events keep the pattern's name, never the matched text.
- Rule hits are never written into the decoder prompt: training always had RULE_HITS "none".

The matcher keeps only HMACs of normalized n-grams, never the alias text (the key comes from the environment).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass, field

FOLD = {"ä": "ae", "ö": "oe", "ü": "ue", "ß": "ss", "æ": "ae", "ø": "oe", "œ": "oe"}
# common Cyrillic/Greek look-alikes of Latin letters (after lowercasing)
HOMOGLYPHS = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j",
                            "ѕ": "s", "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l", "α": "a", "ο": "o", "ν": "v", "τ": "t",
                            "ι": "i", "κ": "k", "ρ": "p"})
INVISIBLE = re.compile(r"[\u200b-\u200f\u2060-\u2064\ufeff\ufe00-\ufe0f]")
THOUSANDS = re.compile(r"(?<=\d)[.,'\u00a0\u202f ](?=\d{3}(?!\d))")
DECIMAL_COMMA = re.compile(r"(?<=\d),(?=\d)")
TOKEN = re.compile(r"[a-z0-9]+(?:\.[0-9]+)*")
B64 = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
URLENC = re.compile(r"%[0-9A-Fa-f]{2}")
MAX_N = 6
PATTERN_ACTIONS = ("decoder", "warn", "route_safe", "block")
MAX_PATTERNS, MAX_PATTERN_LEN = 200, 1000


def normalize_text(text: str) -> str:
    """Lowercase, fold umlauts and accents, map look-alikes, unify number formats, collapse whitespace."""
    s = unicodedata.normalize("NFKC", INVISIBLE.sub("", text)).lower()
    s = "".join(FOLD.get(ch, ch) for ch in s).translate(HOMOGLYPHS)
    s = "".join(ch for ch in unicodedata.normalize("NFKD", s) if not unicodedata.combining(ch))
    while True:  # 1.185.000 -> 1185000; 1,185 -> 1185 (consistent on both sides of the match)
        t = THOUSANDS.sub("", s)
        if t == s:
            break
        s = t
    s = DECIMAL_COMMA.sub(".", s)
    return " ".join(s.split())


def decoded_variants(text: str) -> list[str]:
    """Extra texts to scan: URL-decoded text and base64 tokens that decode to readable text."""
    out = []
    if URLENC.search(text):
        out.append(urllib.parse.unquote(text))
    for tok in B64.findall(text):
        try:
            raw = base64.b64decode(tok + "=" * (-len(tok) % 4), altchars=b"-_" if ("-" in tok or "_" in tok) else None)
            dec = raw.decode("utf-8")
        except Exception:
            continue
        if dec and sum(ch.isprintable() or ch.isspace() for ch in dec) / len(dec) > 0.9:
            out.append(dec)
    return out


def tokens(text: str) -> list[str]:
    return TOKEN.findall(normalize_text(text))


CREDENTIALS = [
    ("private_key", re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("llm_api_key", re.compile(r"\bsk-(?:proj-|ant-(?:api\d+-)?)?[A-Za-z0-9_-]{24,}")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe_key", re.compile(r"\b[rs]k_live_[0-9a-zA-Z]{24,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("url_with_password", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:[^\s@/]{6,}@[^\s/]+")),
    ("assigned_secret", re.compile(
        r"(?i)\b(?:password|passwd|pwd|passwort|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)"
        r"\b\s*[:=]\s*[\"']?(?P<v>[^\s\"'<>{}]{8,})")),
]
PLACEHOLDER = re.compile(r"(?i)^(x+|\*+|\.+|changeme|example\S*|your[_-]\S*|dummy\S*|test\S*|placeholder\S*|secret|password|\$\{.*|"
                         r"<.*>|os\.environ.*|process\.env.*|env\(.*)$")


def credential_hits(text: str) -> list[str]:
    kinds = []
    for kind, rx in CREDENTIALS:
        for m in rx.finditer(text):
            if kind == "assigned_secret" and PLACEHOLDER.match(m.group("v")):
                continue
            kinds.append(kind)
            break
    return kinds


class PatternError(ValueError):
    pass


@dataclass
class Pattern:
    name: str
    action: str          # decoder | warn | route_safe | block
    entry: str | None    # a register entry id the pattern stands for, or None
    rx: object           # a compiled RE2 pattern


def _re2():
    try:
        import re2
    except ImportError as e:  # the gateway dependency group installs google-re2
        raise PatternError("custom patterns need google-re2 (uv sync --group gateway)") from e
    return re2


def compile_pattern(spec: dict) -> Pattern:
    """One custom pattern from the policy. Raises PatternError with a message for the admin."""
    re2 = _re2()
    name, src = str(spec.get("name") or ""), spec.get("pattern")
    if not isinstance(src, str) or not src.strip() or len(src) > MAX_PATTERN_LEN:
        raise PatternError(f"{name or 'pattern'}: the pattern must be 1 to {MAX_PATTERN_LEN} characters")
    opts = re2.Options()
    opts.case_sensitive = not spec.get("ignore_case", True)
    opts.log_errors = False
    opts.max_mem = 8 << 20
    try:
        rx = re2.compile(src, opts)
    except re2.error as e:
        msg = e.args[0] if e.args else str(e)
        msg = msg.decode(errors="replace") if isinstance(msg, bytes) else str(msg)
        raise PatternError(f"{name or 'pattern'}: not valid RE2 syntax ({msg})") from None
    if rx.search("") is not None:
        raise PatternError(f"{name or 'pattern'}: matches empty text, so it would match every request")
    return Pattern(name=name, action=spec.get("action", "decoder"), entry=spec.get("entry") or None, rx=rx)


def compile_patterns(specs: list[dict]) -> list[Pattern]:
    return [compile_pattern(s) for s in specs or []]


def pattern_matches(patterns: list[Pattern], text: str, max_spans: int = 5) -> list[dict]:
    """For the admin's test box: which patterns match a sample text, with where (character offsets)."""
    out = []
    for p in patterns:
        spans = []
        for v in [text] + decoded_variants(text):
            for m in p.rx.finditer(v):
                spans.append({"start": m.start(), "end": m.end(), "decoded": v is not text})
                if len(spans) >= max_spans:
                    break
            if len(spans) >= max_spans:
                break
        if spans:
            out.append({"name": p.name, "action": p.action, "entry": p.entry, "spans": spans})
    return out


@dataclass
class RuleHits:
    alias_entries: list[str] = field(default_factory=list)
    credentials: list[str] = field(default_factory=list)
    patterns: list[dict] = field(default_factory=list)  # {name, action, entry} of each custom pattern that matched

    @property
    def force_decoder(self) -> bool:
        """An alias or a `decoder` pattern hit: the encoder may not clear the request."""
        return bool(self.alias_entries) or any(p["action"] == "decoder" for p in self.patterns)

    @property
    def pattern_floor(self) -> str | None:
        """The strictest fixed action among the pattern hits (warn < route_safe < block), or None."""
        rank = {"warn": 1, "route_safe": 2, "block": 3}
        acts = [p["action"] for p in self.patterns if p["action"] in rank]
        return max(acts, key=rank.get) if acts else None

    def as_dict(self) -> dict:
        return {"alias_entries": self.alias_entries, "credentials": self.credentials,
                "patterns": [p["name"] for p in self.patterns]}


class AliasMatcher:
    """HMACs of each entry's normalized name and aliases (as token n-grams) -> entry ids."""

    def __init__(self, key: bytes, entries: list[dict]) -> None:
        self.key = key
        self.index: dict[str, set[str]] = {}
        self.max_n = 1
        for e in entries:
            if e.get("public"):
                continue
            for phrase in [e.get("name") or ""] + list(e.get("aliases") or []):
                toks = tokens(phrase)
                if not toks or len(toks) > MAX_N or len(" ".join(toks)) < 3:
                    continue
                self.index.setdefault(self._h(" ".join(toks)), set()).add(e["id"])
                self.max_n = max(self.max_n, len(toks))

    def _h(self, s: str) -> str:
        return hmac.new(self.key, s.encode(), hashlib.sha256).hexdigest()

    def match(self, text: str) -> list[str]:
        hits: set[str] = set()
        for variant in [text] + decoded_variants(text):
            toks = tokens(variant)
            for n in range(1, self.max_n + 1):
                for i in range(len(toks) - n + 1):
                    ids = self.index.get(self._h(" ".join(toks[i:i + n])))
                    if ids:
                        hits |= ids
        return sorted(hits, key=lambda x: (len(x), x))


def run_rules(texts: list[str], matcher: AliasMatcher | None, patterns: list[Pattern] | None = None) -> RuleHits:
    hits = RuleHits()
    seen: set[str] = set()
    for t in texts:
        if matcher:
            hits.alias_entries += [e for e in matcher.match(t) if e not in hits.alias_entries]
        for v in [t] + decoded_variants(t):
            hits.credentials += [k for k in credential_hits(v) if k not in hits.credentials]
            for p in patterns or []:
                if p.name not in seen and p.rx.search(v) is not None:
                    seen.add(p.name)
                    hits.patterns.append({"name": p.name, "action": p.action, "entry": p.entry})
    return hits
