"""Opt-in evidence: the request text behind a flagged decision.

Off by default: events never hold request text. With the policy's `evidence.enabled`, the decide service stores, for
flagged decisions whose action is in `evidence.actions`, what the layers saw (the decoder bodies, the agent call's new
blocks, the texts the rules scanned) and the decoder's one-sentence reasons. Before encryption every credential match is
masked (gateway.rules patterns). The payload is AES-256-GCM encrypted with the key from the environment (config
`evidence_key_env`, 32 bytes, base64), with the event ID as associated data so a ciphertext can't be moved to another
event. Rows expire after `evidence.retention_days`; the admin app logs every view (store.evidence_access).
"""
from __future__ import annotations

import base64
import binascii
import json
import os

from gateway.rules import CREDENTIALS, PLACEHOLDER

MAX_BYTES = 256 * 1024


class EvidenceKeyError(ValueError):
    pass


def parse_key(value: str | None) -> bytes | None:
    """The AES key from its base64 form; None when unset. Raises EvidenceKeyError when malformed."""
    if not value:
        return None
    try:
        key = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as e:
        raise EvidenceKeyError("evidence key: not base64") from e
    if len(key) != 32:
        raise EvidenceKeyError(f"evidence key: {len(key)} bytes, need 32 (openssl rand -base64 32)")
    return key


def mask_credentials(text: str) -> str:
    """Replace each credential match with [credential:<kind>] (placeholders such as `password = changeme` stay)."""
    for kind, rx in CREDENTIALS:
        def sub(m, kind=kind):
            if kind == "assigned_secret":
                v = m.group("v")
                if PLACEHOLDER.match(v):
                    return m.group(0)
                return m.group(0)[: m.start("v") - m.start(0)] + f"[credential:{kind}]"
            return f"[credential:{kind}]"
        text = rx.sub(sub, text)
    return text


def build_payload(parts: list[dict], rule_texts: list[str], new_blocks: list[str]) -> dict:
    """parts: [{part, text, reason}] (the decoder bodies, reason None when the decoder didn't judge the part).
    Texts are masked and the whole payload is capped at MAX_BYTES (longest texts cut first, `truncated` set)."""
    out = {"parts": [{**p, "text": mask_credentials(p["text"])} for p in parts],
           "rule_texts": [mask_credentials(t) for t in rule_texts],
           "new_blocks": [mask_credentials(t) for t in new_blocks],
           "truncated": False}
    while len(json.dumps(out, ensure_ascii=False).encode()) > MAX_BYTES:
        out["truncated"] = True
        slots = [(len(p["text"]), "parts", i) for i, p in enumerate(out["parts"])] + \
                [(len(t), k, i) for k in ("rule_texts", "new_blocks") for i, t in enumerate(out[k])]
        n, k, i = max(slots)
        if n <= 1000:
            out["rule_texts"], out["new_blocks"] = [], []
            break
        if k == "parts":
            out["parts"][i]["text"] = out["parts"][i]["text"][: n // 2] + " […]"
        else:
            out[k][i] = out[k][i][: n // 2] + " […]"
    return out


def _aesgcm(key: bytes):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # imported here: only needed when evidence is on
    return AESGCM(key)


def encrypt(key: bytes, event_id: str, payload: dict) -> tuple[bytes, bytes]:
    nonce = os.urandom(12)
    ct = _aesgcm(key).encrypt(nonce, json.dumps(payload, ensure_ascii=False).encode(), event_id.encode())
    return nonce, ct


def decrypt(key: bytes, event_id: str, nonce: bytes, ciphertext: bytes) -> dict:
    return json.loads(_aesgcm(key).decrypt(nonce, ciphertext, event_id.encode()))
