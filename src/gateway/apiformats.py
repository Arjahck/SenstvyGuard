"""Render training-shape messages as the three LLM API request formats a client would send (tests, replay, demo)."""
from __future__ import annotations

import json


def to_openai_chat(messages: list[dict]) -> dict:
    out = []
    for m in messages:
        if m["role"] in ("system", "user"):
            out.append({"role": m["role"], "content": m["text"]})
        elif m["role"] == "assistant":
            a = {"role": "assistant", "content": m["text"] or None}
            if m.get("tool_calls"):
                a["tool_calls"] = [{"id": c["id"], "type": "function",
                                    "function": {"name": c["name"], "arguments": json.dumps(c["args"])}}
                                   for c in m["tool_calls"]]
            out.append(a)
        else:
            out.append({"role": "tool", "tool_call_id": m["tool_call_id"], "content": m["text"]})
    return {"messages": out}


def to_anthropic(messages: list[dict]) -> dict:
    body: dict = {"messages": []}
    sys = [m["text"] for m in messages if m["role"] == "system"]
    if sys:
        body["system"] = sys[0] if len(sys) == 1 else [{"type": "text", "text": t} for t in sys]
    msgs = body["messages"]
    for m in messages:
        if m["role"] == "system":
            continue
        if m["role"] == "user":
            msgs.append({"role": "user", "content": m["text"]})
        elif m["role"] == "assistant":
            content = [{"type": "text", "text": m["text"]}] if m["text"] else []
            content += [{"type": "tool_use", "id": c["id"], "name": c["name"], "input": c["args"]}
                        for c in m.get("tool_calls") or []]
            msgs.append({"role": "assistant", "content": content})
        else:  # consecutive tool results share one user message
            blk = {"type": "tool_result", "tool_use_id": m["tool_call_id"], "content": m["text"]}
            if msgs and msgs[-1]["role"] == "user" and isinstance(msgs[-1]["content"], list) \
                    and all(b["type"] == "tool_result" for b in msgs[-1]["content"]):
                msgs[-1]["content"].append(blk)
            else:
                msgs.append({"role": "user", "content": [blk]})
    return body


def to_responses(messages: list[dict]) -> dict:
    body: dict = {"input": []}
    items = body["input"]
    first_sys = True
    for m in messages:
        if m["role"] == "system" and first_sys:
            body["instructions"] = m["text"]
            first_sys = False
        elif m["role"] in ("system", "user"):
            items.append({"type": "message", "role": m["role"], "content": [{"type": "input_text", "text": m["text"]}]})
        elif m["role"] == "assistant":
            if m["text"] or not m.get("tool_calls"):
                items.append({"type": "message", "role": "assistant",
                              "content": [{"type": "output_text", "text": m["text"]}]})
            items += [{"type": "function_call", "call_id": c["id"], "name": c["name"],
                       "arguments": json.dumps(c["args"])} for c in m.get("tool_calls") or []]
        else:
            items.append({"type": "function_call_output", "call_id": m["tool_call_id"], "output": m["text"]})
    return body


FORMATS = {"openai_chat": to_openai_chat, "anthropic_messages": to_anthropic, "openai_responses": to_responses}
