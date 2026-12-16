"""Decoder prompt rendering: the register, a chat conversation or an agent call, filled into prompts/decoder_v1.md.

The models were trained and evaluated on prompts rendered by exactly this code, so production prompts are
byte-identical to training. Don't change the rendering: the model repository's parity test compares it, byte for
byte, with every exported validation prompt. `gateway.config` checks the template's SHA-256 against the freeze at
startup.

The instruction comes first, so it is a shared prefix that vLLM can cache.
"""
from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from pathlib import Path

PROMPTS_DIR = Path(__file__).resolve().parents[2] / "prompts"
NO_REGISTER = "(no register is available for this request)"
AGENT_PROMPTS = {"decoder_v1"}  # prompt versions that know agent calls


def template_path(version: str) -> Path:
    return PROMPTS_DIR / f"{version}.md"


@lru_cache(maxsize=None)
def template(version: str) -> str:
    return template_path(version).read_text(encoding="utf-8")


def template_hash(version: str) -> str:
    return hashlib.sha256(template(version).encode()).hexdigest()[:12]


def render_entry(display_id: str, e: dict) -> str:
    aliases = ", ".join(e.get("aliases") or []) or "-"
    public = " / ".join(e.get("public_facts") or []) or "-"
    return (f"[{display_id}] {e['name']} | aliases: {aliases} | {e['category']} | {e['severity']}\n"
            f"     {e['description'].strip()}\n"
            f"     Public: {public}")


def render_register(entries: list[tuple[str, dict]]) -> str:
    return "\n".join(render_entry(i, e) for i, e in entries) if entries else NO_REGISTER


def render_conversation(conversation: list[dict]) -> str:
    return "\n\n".join(f"{t['role'].upper()}: {t['text'].strip()}" for t in conversation)


def render_agent(messages: list[dict]) -> str:
    """One agent call as the gateway sees it (decoder_v1): every message sent so far, tool definitions left out."""
    out = []
    for m in messages:
        role = m["role"]
        if role == "system":
            out.append(f"SYSTEM: {m['text'].strip()}")
        elif role == "user":
            out.append(f"TASK: {m['text'].strip()}")
        elif role == "assistant":
            lines = [f"AGENT: {m['text'].strip()}"] if (m.get("text") or "").strip() else []
            lines += [f"TOOL CALL {c['name']}: {json.dumps(c.get('args'), ensure_ascii=False)}"
                      for c in m.get("tool_calls") or []]
            out.append("\n".join(lines))
        elif role == "tool":
            out.append(f"TOOL RESULT {m['name']}:\n{m['text'].strip()}")
        else:
            raise ValueError(f"unknown role {role!r}")
    return "\n\n".join(out)


def fill_template(version: str, entries: list[tuple[str, dict]], body: str,
                  rule_hits: str = "none", session: str = "none") -> str:
    """The prompt text for (display_id, entry) pairs in display order and a rendered body.
    RULE_HITS and SESSION stay "none": the models were trained that way."""
    text = (template(version)
            .replace("{{REGISTER}}", render_register(entries))
            .replace("{{RULE_HITS}}", rule_hits)
            .replace("{{SESSION}}", session)
            .replace("{{CONVERSATION}}", body))
    return text.rstrip() + "\n"
