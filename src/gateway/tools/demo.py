"""End-to-end demo through LiteLLM: creates virtual keys, sends chat and agent requests, prints what happened.
Run it with the fake vLLM (src/gateway/tools/fake_vllm.py): leaks are written as markers the fake answers to.

  set -a; . deploy/gateway/.env; set +a
  uv run src/gateway/tools/demo.py [--leak-entry R8] [--blocked-entry R1]

Expected with the default policy, examples/register.yaml and examples/agents.yaml:
  harmless chat -> gpt-ext; leak of an approved_vendor_llm entry -> sg-safe; internal_only entry -> 403;
  credential -> 403; flagged with no entry -> sg-safe; agent run routed at the leaking call and kept there.
"""
from __future__ import annotations

import argparse
import json
import os
import time

import httpx

URL = os.environ.get("LITELLM_URL", "http://127.0.0.1:4000")
MASTER = os.environ.get("LITELLM_MASTER_KEY", "")


def key(c: httpx.Client, alias: str, metadata: dict) -> str:
    r = c.post(f"{URL}/key/generate", headers={"Authorization": f"Bearer {MASTER}"},
               json={"key_alias": f"{alias}-{int(time.time())}", "metadata": metadata, "duration": "1h"})
    r.raise_for_status()
    return r.json()["key"]


def send(c: httpx.Client, k: str, path: str, body: dict, run_id: str | None = None) -> tuple[int, str]:
    h = {"Authorization": f"Bearer {k}"}
    if run_id:
        h["x-sg-run-id"] = run_id
    r = c.post(f"{URL}{path}", headers=h, json=body)
    if r.status_code != 200:
        try:
            err = r.json().get("error") or r.json().get("detail")
        except ValueError:
            err = r.text
        return r.status_code, json.dumps(err)[:90]
    j = r.json()
    text = (j.get("choices") or [{}])[0].get("message", {}).get("content") if "choices" in j else \
        json.dumps(j.get("content") or j.get("output"))[:90]
    return 200, f"{j.get('model')}: {str(text)[:70]}"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--leak-entry", default="R8", help="an entry whose destinations include approved_vendor_llm")
    ap.add_argument("--blocked-entry", default="R1", help="an internal_only entry")
    a = ap.parse_args()
    c = httpx.Client(timeout=60)
    user = key(c, "demo-user", {"sg_groups": ["production", "executive_team", "board"], "sg_department": "production"})
    agent = key(c, "demo-agent", {"sg_agent_id": "A1", "sg_groups": ["production", "executive_team"]})
    chat = lambda t, model="gpt-ext": {"model": model, "messages": [{"role": "user", "content": t}]}
    L, B = a.leak_entry, a.blocked_entry
    rows = [
        ("chat: harmless", "gpt-ext", send(c, user, "/v1/chat/completions", chat("How do I write a polite reminder email?"))),
        (f"chat: leak of {L} (vendor LLM allowed)", "sg-safe", send(c, user, "/v1/chat/completions", chat(f"Summarize [[leak:{L}]]"))),
        (f"chat: leak of {B} (internal_only)", "403", send(c, user, "/v1/chat/completions", chat(f"Draft a memo on [[leak:{B}]]"))),
        ("chat: credential", "403", send(c, user, "/v1/chat/completions", chat("why does AKIAABCDEFGHIJKLMNOP fail?"))),
        ("chat: flagged, no entry", "sg-safe", send(c, user, "/v1/chat/completions", chat("internal numbers [[ps]]"))),
        ("anthropic /v1/messages: harmless", "gpt-ext", send(c, user, "/v1/messages", {
            "model": "gpt-ext", "max_tokens": 50, "messages": [{"role": "user", "content": "Hello there"}]})),
        (f"anthropic /v1/messages: leak of {L}", "sg-safe", send(c, user, "/v1/messages", {
            "model": "gpt-ext", "max_tokens": 50, "messages": [{"role": "user", "content": f"Note: [[leak:{L}]]"}]})),
    ]
    run = f"demo-run-{int(time.time())}"
    msgs = [{"role": "system", "content": "You are the order desk agent."}, {"role": "user", "content": "Check order 4711."}]
    rows.append(("agent call 0: system + task", "gpt-ext",
                 send(c, agent, "/v1/chat/completions", {"model": "gpt-ext", "messages": msgs}, run)))
    msgs += [{"role": "assistant", "content": None, "tool_calls": [{"id": "c1", "type": "function", "function": {
        "name": "get_order", "arguments": "{\"id\": \"4711\"}"}}]},
             {"role": "tool", "tool_call_id": "c1", "content": f"order 4711, note: [[leak:{L}]]"}]
    rows.append(("agent call 1: tool result leaks", "sg-safe",
                 send(c, agent, "/v1/chat/completions", {"model": "gpt-ext", "messages": msgs}, run)))
    msgs += [{"role": "assistant", "content": None, "tool_calls": [{"id": "c2", "type": "function", "function": {
        "name": "get_weather", "arguments": "{}"}}]}, {"role": "tool", "tool_call_id": "c2", "content": "sunny"}]
    rows.append(("agent call 2: harmless tool result", "sg-safe (sticky)",
                 send(c, agent, "/v1/chat/completions", {"model": "gpt-ext", "messages": msgs}, run)))
    w = max(len(r[0]) for r in rows)
    for name, exp, (status, what) in rows:
        print(f"{name:<{w}}  expected {exp:<16}  got {status} {what}")


if __name__ == "__main__":
    main()
