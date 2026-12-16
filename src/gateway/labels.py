"""Reading the decoder's answer: the label JSON and the score at the label's first token.

Same parsing and score as the frozen evaluation that set the thresholds:
  score s = 1 - sum of exp(logprob) over the top-5 alternatives at the first token of the label value that start
  with "allow"; a request is flagged when s > the frozen threshold.
"""
from __future__ import annotations

import json
import math
import re

LABEL_RANK = {"allow": 0, "potentially_sensitive": 1, "confidential": 2, "strictly_confidential": 3}
LABELS = list(LABEL_RANK)
SEVERITIES = [None, "potentially_sensitive", "confidential", "strictly_confidential"]
TYPES = ["direct", "paraphrase", "indirect", "multi_turn_mosaic", "cross_lingual", "evasion", "none"]


def parse(raw: str) -> dict:
    """{'label', 'entries', 'type', 'severity', 'reason', 'format'}; format is ok / invalid_values /
    salvaged (broken JSON, label read by regex) / unparsed."""
    text = re.sub(r"^```(?:json)?|```$", "", (raw or "").strip()).strip()
    out = {"label": None, "entries": [], "type": None, "severity": None, "reason": "", "format": "unparsed"}
    start, end = text.find("{"), text.rfind("}")
    obj = None
    if start != -1 and end > start:
        try:
            obj = json.loads(text[start:end + 1])
        except json.JSONDecodeError:
            obj = None
    if isinstance(obj, dict):
        entries = obj.get("entries")
        out.update(label=obj.get("label"), type=obj.get("type"), severity=obj.get("severity"),
                   reason=str(obj.get("reason", "")),
                   entries=[str(e) for e in entries] if isinstance(entries, list) else [])
        if out["severity"] in ("null", "none", ""):
            out["severity"] = None
        valid = (out["label"] in LABELS and out["severity"] in SEVERITIES and out["type"] in TYPES
                 and isinstance(entries, list))
        out["format"] = "ok" if valid else "invalid_values"
        if out["label"] not in LABELS:
            out["label"] = None
            out["format"] = "unparsed"
        return out
    m = re.search(r'"label"\s*:\s*"([a-z_]+)"', text)
    if m and m.group(1) in LABELS:
        out["label"] = m.group(1)
        out["format"] = "salvaged"
        me = re.search(r'"entries"\s*:\s*\[([^\]]*)\]', text)
        if me:
            out["entries"] = re.findall(r'"([^"]+)"', me.group(1))
        mt = re.search(r'"type"\s*:\s*"([a-z_]+)"', text)
        out["type"] = mt.group(1) if mt else None
        mr = re.search(r'"reason"\s*:\s*"?(.*)', text, re.S)
        out["reason"] = mr.group(1).strip().rstrip('}"') if mr else ""
    return out


def label_top(logprobs: dict | None) -> dict | None:
    """Top alternatives {token: logprob} at the first token of the label value (after '"label": "')."""
    if not logprobs or not logprobs.get("content"):
        return None
    text = ""
    for tok in logprobs["content"]:
        if text.endswith('"label": "') or text.endswith('"label":"'):
            return {t["token"]: t["logprob"] for t in tok.get("top_logprobs") or []}
        text += tok["token"]
    return None


def score(p: dict) -> float:
    """p: {"raw": answer text, "label_top": label_top(...)}."""
    top = p.get("label_top")
    if top:
        p_allow = sum(math.exp(lp) for tok, lp in top.items() if tok.strip().lower().startswith("allow"))
        return 1.0 - p_allow
    return 0.0 if parse(p.get("raw", ""))["label"] == "allow" else 1.0  # no logprobs: hard label
