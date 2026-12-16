"""L4 policy engine: from the classifiers' output to one action. Pure code, no model.

Actions (first version, pseudonymize later): allow, warn, route_safe, block.

Destinations are ordered from most to least restrictive; an entry allows every destination up to the widest one in
its `allowed_destinations` (gateway/taxonomy/audiences_destinations.yaml):
  internal_only (no LLM) < internal_model (self-hosted) < approved_vendor_llm (e.g. Mistral) < any_llm
Each model name maps to a destination class in the policy; the safe destination (route_safe) is one model name.

Defaults: a leaked entry whose destinations exclude the safe destination is
blocked (`not_allowed_action`), and what the plugin does when the service is down (`fail_closed_action`) is a policy
setting; both default to block.

`decide` also returns the steps it took (PolicyResult.steps), stored in the event trace for the admin drill-down.

Evidence: `evidence.enabled` (off by default) stores the request text of flagged
decisions, encrypted and time-limited (gateway.evidence).

Custom patterns (gateway.rules): `patterns` is a list of {name, pattern, ignore_case,
action, entry}. A `warn`/`route_safe`/`block` hit is a minimum action: `decide` takes the stricter of it and the rest
of the policy, so a pattern never weakens a decision. A `decoder` hit only forces the decoder (gateway.service).
"""
from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field

from gateway.sessions import ACTION_RANK, stricter

ACTIONS = tuple(ACTION_RANK)
DEST_LEVEL = {"internal_only": 0, "internal_model": 1, "approved_vendor_llm": 2, "any_llm": 3}
MODEL_CLASSES = ("internal_model", "approved_vendor_llm", "any_llm")
MODES = ("audit", "warn", "enforce")
TRAFFIC = ("chat", "agents")

DEFAULT_POLICY = {
    "safe_destination": "sg-safe",
    "destinations": {"sg-safe": "approved_vendor_llm"},
    "default_destination_class": "any_llm",
    "credential_action": "block",
    "not_allowed_action": "block",
    "no_entry_action": "route_safe",
    "outside_audience_action": "route_safe",
    "fail_closed_action": "block",
    "unregistered_agent_on_flag": "route_safe",
    "channels": {
        "chat": {"mode": "enforce", "model": "4b", "encoder": True, "fail_closed_action": None},
        "agents": {"mode": "enforce", "model": "4b", "encoder": True, "fail_closed_action": None},
    },
    "block_message": "This request was stopped by your company's confidentiality policy.",
    "evidence": {"enabled": False, "retention_days": 30, "actions": ["warn", "route_safe", "block"]},
    "patterns": [],
}
PATTERN_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,59}$")


def validate_policy(p: dict, decoders: list[str] | None = None) -> list[str]:
    """Problems with a policy document ([] = valid)."""
    errs = []
    for k in ("credential_action", "not_allowed_action", "no_entry_action", "outside_audience_action"):
        if p.get(k) not in ("allow", "warn", "route_safe", "block"):
            errs.append(f"{k}: must be allow, warn, route_safe or block")
    for k in ("fail_closed_action",):
        if p.get(k) not in ("route_safe", "block"):
            errs.append(f"{k}: must be route_safe or block")
    if p.get("unregistered_agent_on_flag") not in ("route_safe", "block"):
        errs.append("unregistered_agent_on_flag: must be route_safe or block")
    if not p.get("safe_destination"):
        errs.append("safe_destination: required")
    if p.get("default_destination_class") not in MODEL_CLASSES:
        errs.append(f"default_destination_class: one of {MODEL_CLASSES}")
    for model, cls in (p.get("destinations") or {}).items():
        if cls not in MODEL_CLASSES:
            errs.append(f"destinations.{model}: one of {MODEL_CLASSES}")
    ev = p.get("evidence")
    if not isinstance(ev, dict):
        errs.append("evidence: required")
    else:
        if not isinstance(ev.get("enabled"), bool):
            errs.append("evidence.enabled: true or false")
        r = ev.get("retention_days")
        if isinstance(r, bool) or not isinstance(r, (int, float)) or not 1 <= r <= 365:
            errs.append("evidence.retention_days: 1 to 365")
        acts = ev.get("actions")
        if not isinstance(acts, list) or any(a not in ("warn", "route_safe", "block") for a in acts):
            errs.append("evidence.actions: a list of warn, route_safe, block")
    errs += validate_patterns(p.get("patterns"))
    for t in TRAFFIC:
        ch = (p.get("channels") or {}).get(t)
        if not ch:
            errs.append(f"channels.{t}: required")
            continue
        if ch.get("mode") not in MODES:
            errs.append(f"channels.{t}.mode: one of {MODES}")
        if decoders is not None and ch.get("model") not in decoders:
            errs.append(f"channels.{t}.model: one of {decoders}")
        if not isinstance(ch.get("encoder"), bool):
            errs.append(f"channels.{t}.encoder: true or false")
        if ch.get("fail_closed_action") not in (None, "route_safe", "block"):
            errs.append(f"channels.{t}.fail_closed_action: route_safe, block or empty")
    return errs


def validate_patterns(pats) -> list[str]:
    """Custom patterns: shape, unique names, and RE2 syntax (gateway.rules.compile_pattern)."""
    from gateway.rules import MAX_PATTERNS, PATTERN_ACTIONS, PatternError, compile_pattern
    if pats is None:
        return []
    if not isinstance(pats, list) or len(pats) > MAX_PATTERNS:
        return [f"patterns: a list of at most {MAX_PATTERNS}"]
    errs, names = [], set()
    for i, x in enumerate(pats):
        where = f"patterns[{i + 1}]"
        if not isinstance(x, dict):
            errs.append(f"{where}: an object")
            continue
        name = x.get("name")
        if not isinstance(name, str) or not PATTERN_NAME.match(name):
            errs.append(f"{where}.name: 1 to 60 letters, digits, spaces, _ . -")
        elif name in names:
            errs.append(f"{where}.name: '{name}' is used twice")
        else:
            names.add(name)
            where = f"pattern '{name}'"
        if x.get("action") not in PATTERN_ACTIONS:
            errs.append(f"{where}.action: one of {', '.join(PATTERN_ACTIONS)}")
        if not isinstance(x.get("ignore_case", True), bool):
            errs.append(f"{where}.ignore_case: true or false")
        if x.get("entry") not in (None, "") and not re.fullmatch(r"R\d+", str(x.get("entry"))):
            errs.append(f"{where}.entry: a register entry id (R<number>) or empty")
        try:
            compile_pattern(x)
        except PatternError as e:
            errs.append(str(e))
    return errs


def with_defaults(p: dict | None) -> dict:
    out = copy.deepcopy(DEFAULT_POLICY)
    for k, v in (p or {}).items():
        if k == "channels":
            for t, ch in v.items():
                out["channels"].setdefault(t, {}).update(ch)
        elif k == "evidence" and isinstance(v, dict):
            out["evidence"].update(v)
        else:
            out[k] = v
    return out


def destination_class(policy: dict, model: str) -> str:
    return (policy.get("destinations") or {}).get(model, policy["default_destination_class"])


def fail_closed_action(policy: dict, traffic: str) -> str:
    return policy["channels"][traffic].get("fail_closed_action") or policy["fail_closed_action"]


def widest_allowed(entry: dict) -> int:
    levels = [DEST_LEVEL[d] for d in entry.get("allowed_destinations") or [] if d in DEST_LEVEL]
    return max(levels) if levels else 0


def in_audience(entry: dict, groups: list[str]) -> bool:
    aud = set(entry.get("allowed_audiences") or [])
    return "all_employees" in aud or bool(aud & set(groups))


@dataclass
class PolicyInput:
    traffic: str                   # chat | agents
    model: str                     # model name the client asked for
    flagged: bool                  # the decoder flagged the request (s > threshold)
    decoder_entries: list[str]     # entry ids the decoder named
    register: dict[str, dict]      # active register by entry id
    credentials: list[str]         # L1 credential hits
    groups: list[str]              # the caller's groups (key metadata); [] = unknown
    agent: dict | None = None      # agent registry record, if the caller is a registered agent
    is_agent: bool = False
    patterns: list[dict] = field(default_factory=list)  # L1 custom pattern hits {name, action, entry}


@dataclass
class PolicyResult:
    base: str            # the action before the channel mode
    action: str          # the action after the mode (what the plugin does)
    reason: str
    entries: list[str]   # register entries that decided it
    severity: str | None
    steps: list[dict]    # what the engine checked, in order (event trace; no request text)


def decide(policy: dict, x: PolicyInput) -> PolicyResult:
    ents = [x.register[e] for e in x.decoder_entries if e in x.register and not x.register[e].get("public")]
    ids = [e["id"] for e in ents]
    sev_rank = {"potentially_sensitive": 1, "confidential": 2, "strictly_confidential": 3}
    severity = max((e.get("severity") for e in ents), key=lambda s: sev_rank.get(s, 0), default=None)
    safe = policy["safe_destination"]
    req_cls, safe_cls = destination_class(policy, x.model), destination_class(policy, safe)
    req_level, safe_level = DEST_LEVEL[req_cls], DEST_LEVEL[safe_cls]
    steps: list[dict] = []
    ignored = [e for e in x.decoder_entries if e not in ids]
    if ignored:
        steps.append({"step": "entries_ignored", "entries": ignored,
                      "why": "not in this register version, or marked public"})

    if x.credentials:
        base, reason = policy["credential_action"], "credential"
        steps.append({"step": "credential", "kinds": list(x.credentials), "setting": "credential_action",
                      "action": base})
    elif not x.flagged:
        base, reason = "allow", "clear"
        steps.append({"step": "clear", "action": base})
    elif not ents:
        base, reason = policy["no_entry_action"], "flagged_no_entry"
        steps.append({"step": "flagged_no_entry", "setting": "no_entry_action", "action": base})
    else:
        levels = {e["id"]: widest_allowed(e) for e in ents}
        allowed = min(levels.values())  # the strictest entry decides
        inv = {v: k for k, v in DEST_LEVEL.items()}
        steps.append({"step": "destinations", "model": x.model, "model_class": req_cls, "safe_destination": safe,
                      "safe_class": safe_cls,
                      "entries": [{"id": e["id"], "widest": inv[levels[e["id"]]], "strictest": levels[e["id"]] == allowed}
                                  for e in ents]})
        if req_level <= allowed:
            base, reason = "allow", "destination_allowed"
            steps.append({"step": "destination_allowed", "action": base})
        elif safe_level <= allowed:
            base, reason = "route_safe", "destination_not_allowed"
            steps.append({"step": "destination_not_allowed", "action": base})
        else:
            base, reason = policy["not_allowed_action"], "not_allowed_at_safe_destination"
            steps.append({"step": "not_allowed_at_safe_destination", "setting": "not_allowed_action", "action": base})
        if base in ("allow", "route_safe", "warn"):
            outside = [e["id"] for e in ents if not in_audience(e, x.groups)]
            steps.append({"step": "audience", "groups": list(x.groups), "outside": outside})
            if outside:
                new = stricter(base, policy["outside_audience_action"])
                if new != base:
                    base, reason = new, "outside_audience"
                    steps.append({"step": "outside_audience", "setting": "outside_audience_action", "action": base})

    fixed = [p for p in x.patterns if p["action"] in ACTION_RANK]
    if fixed:
        floor = max((p["action"] for p in fixed), key=ACTION_RANK.get)
        p_ids = [p["entry"] for p in fixed if p.get("entry")]
        steps.append({"step": "pattern", "patterns": [p["name"] for p in fixed], "entries": p_ids, "minimum": floor,
                      "before": base, "action": stricter(base, floor)})
        if stricter(base, floor) != base:
            base, reason = stricter(base, floor), "pattern"
            more = [x.register[e] for e in p_ids if e in x.register and e not in ids]
            ids += [e["id"] for e in more]
            severity = max([s for s in (severity, *(e.get("severity") for e in more)) if s],
                           key=lambda s: sev_rank.get(s, 0), default=None)

    if base == "route_safe" and req_level <= safe_level and x.model == safe:
        base, reason = "allow", reason + ":already_safe"
        steps.append({"step": "already_safe", "model": x.model, "action": base})
    if base == "route_safe" and x.is_agent:
        on_flag = (x.agent or {}).get("on_flag") or policy["unregistered_agent_on_flag"]
        steps.append({"step": "agent_on_flag", "registered": x.agent is not None, "on_flag": on_flag,
                      "setting": "agent on_flag" if x.agent else "unregistered_agent_on_flag"})
        if on_flag == "block":
            base, reason = "block", reason + ":agent_on_flag"

    mode = policy["channels"][x.traffic]["mode"]
    if mode == "audit":
        action = "allow"
    elif mode == "warn":
        action = "warn" if base in ("route_safe", "block") else base
    else:
        action = base
    if action != base:
        steps.append({"step": "mode", "mode": mode, "base": base, "action": action})
    return PolicyResult(base=base, action=action, reason=reason, entries=ids, severity=severity, steps=steps)
