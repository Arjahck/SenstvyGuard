"""Turn an LLM API request into the message shape the classifiers were trained on.

Training shape (rendered by gateway.prompt `render_agent` / `render_conversation`):
  {"role": "system" | "user", "text"}
  {"role": "assistant", "text", "tool_calls": [{"id", "name", "args"}]}
  {"role": "tool", "tool_call_id", "name", "text"}

Rules that keep the rendered prompt byte-identical to training:
- tool-call arguments are parsed into the JSON value they encode (render_agent re-dumps them with json.dumps);
- a tool result gets its tool name from the call it answers (looked up by id);
- an assistant message with only tool calls has text "" (render_agent then writes no AGENT line);
- Responses API `function_call` items are grouped back into the assistant message they follow.
Tool definitions are dropped; images and files only count as attachments.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

APIS = ("openai_chat", "anthropic_messages", "openai_responses")


@dataclass
class Normalized:
    messages: list[dict]
    tools_declared: bool = False
    attachments: int = 0
    skipped: list[str] = field(default_factory=list)  # item types left out (reasoning, thinking, ...)


def _args(raw) -> object:
    """Tool-call arguments as the JSON value they encode; unparseable strings stay strings."""
    if isinstance(raw, str):
        try:
            return json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError:
            return raw
    return raw if raw is not None else {}


class _Builder:
    def __init__(self) -> None:
        self.out = Normalized(messages=[])
        self.call_names: dict[str, str] = {}

    def text_of(self, content, text_types=("text", "input_text", "output_text")) -> str:
        """Plain text of a content field: a string, or the text parts of a part list joined with newlines."""
        if content is None:
            return ""
        if isinstance(content, str):
            return content
        parts = []
        for p in content:
            if isinstance(p, str):
                parts.append(p)
            elif p.get("type") in text_types:
                parts.append(p.get("text") or "")
            elif p.get("type") in ("refusal",):
                parts.append(p.get("refusal") or "")
            else:
                self.out.attachments += 1
        return "\n".join(parts)

    def add(self, role: str, text: str) -> None:
        self.out.messages.append({"role": role, "text": text})

    def add_call(self, call_id: str, name: str, args) -> None:
        """Append a tool call to the current assistant message, or start one with empty text."""
        last = self.out.messages[-1] if self.out.messages else None
        if not (last and last["role"] == "assistant"):
            last = {"role": "assistant", "text": ""}
            self.out.messages.append(last)
        last.setdefault("tool_calls", []).append({"id": call_id, "name": name, "args": _args(args)})
        self.call_names[call_id] = name

    def add_result(self, call_id: str, text: str, name: str | None = None) -> None:
        self.out.messages.append({"role": "tool", "tool_call_id": call_id,
                                  "name": name or self.call_names.get(call_id, "unknown_tool"), "text": text})


def from_openai_chat(body: dict) -> Normalized:
    b = _Builder()
    b.out.tools_declared = bool(body.get("tools") or body.get("functions"))
    for m in body.get("messages") or []:
        role = m.get("role")
        if role in ("system", "developer"):
            b.add("system", b.text_of(m.get("content")))
        elif role == "user":
            b.add("user", b.text_of(m.get("content")))
        elif role == "assistant":
            msg = {"role": "assistant", "text": b.text_of(m.get("content"))}
            b.out.messages.append(msg)
            calls = list(m.get("tool_calls") or [])
            if m.get("function_call"):  # legacy single function call
                calls.append({"id": m["function_call"].get("name", ""), "function": m["function_call"]})
            for c in calls:
                fn = c.get("function") or {}
                b.add_call(c.get("id") or "", fn.get("name") or "", fn.get("arguments"))
        elif role == "tool":
            b.add_result(m.get("tool_call_id") or "", b.text_of(m.get("content")))
        elif role == "function":  # legacy function result
            b.add_result(m.get("name") or "", b.text_of(m.get("content")), name=m.get("name"))
        else:
            b.out.skipped.append(f"role:{role}")
    return b.out


def from_anthropic(body: dict) -> Normalized:
    b = _Builder()
    b.out.tools_declared = bool(body.get("tools"))
    system = body.get("system")
    if system:
        b.add("system", b.text_of(system))
    for m in body.get("messages") or []:
        role, content = m.get("role"), m.get("content")
        if isinstance(content, str):
            b.add("user" if role == "user" else "assistant", content)
            continue
        if role == "assistant":
            texts = []
            msg = {"role": "assistant", "text": ""}
            b.out.messages.append(msg)
            for blk in content or []:
                t = blk.get("type")
                if t == "text":
                    texts.append(blk.get("text") or "")
                elif t in ("tool_use", "server_tool_use"):
                    b.add_call(blk.get("id") or "", blk.get("name") or "", blk.get("input"))
                elif t in ("thinking", "redacted_thinking"):
                    b.out.skipped.append(t)
                else:
                    b.out.attachments += 1
            msg["text"] = "\n".join(texts)
        else:  # user: tool results first (the API requires it), then text
            texts = []
            for blk in content or []:
                t = blk.get("type")
                if t == "tool_result":
                    b.add_result(blk.get("tool_use_id") or "", b.text_of(blk.get("content")))
                elif t == "text":
                    texts.append(blk.get("text") or "")
                else:
                    b.out.attachments += 1
            if texts:
                b.add("user", "\n".join(texts))
    return b.out


def from_responses(body: dict) -> Normalized:
    b = _Builder()
    b.out.tools_declared = bool(body.get("tools"))
    if body.get("instructions"):
        b.add("system", b.text_of(body["instructions"]))
    items = body.get("input")
    if isinstance(items, str):
        b.add("user", items)
        return b.out
    for it in items or []:
        t = it.get("type") or ("message" if "role" in it else None)
        if t == "message":
            role = {"developer": "system"}.get(it.get("role"), it.get("role"))
            if role not in ("system", "user", "assistant"):
                b.out.skipped.append(f"role:{role}")
                continue
            b.add(role, b.text_of(it.get("content")))
        elif t == "function_call":
            b.add_call(it.get("call_id") or "", it.get("name") or "", it.get("arguments"))
        elif t == "function_call_output":
            out = it.get("output")
            b.add_result(it.get("call_id") or "", out if isinstance(out, str) else b.text_of(out))
        else:
            b.out.skipped.append(t or "unknown")
    return b.out


def normalize(api: str, body: dict) -> Normalized:
    if api == "openai_chat":
        return from_openai_chat(body)
    if api == "anthropic_messages":
        return from_anthropic(body)
    if api == "openai_responses":
        return from_responses(body)
    raise ValueError(f"unknown api {api!r}; expected one of {APIS}")


def is_agent_traffic(norm: Normalized, agent_id: str | None) -> bool:
    """Agent if the caller is a registered agent identity, else if the request carries tools or tool messages.
    (An agent's call 0 is only [system, user], so tools alone would misread it as chat.)"""
    if agent_id:
        return True
    return norm.tools_declared or any(m["role"] == "tool" or m.get("tool_calls") for m in norm.messages)
