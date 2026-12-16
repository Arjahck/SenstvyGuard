"""A fake vLLM chat-completions server for PLUMBING ONLY (tests, a local demo without a GPU). Not a classifier.

It answers in the frozen decoders' output format, with label logprobs, from markers in the REQUEST part of the
prompt:
  [[leak:R5]]     -> confidential, entries [R5], P(allow) 0.05
  [[ps]]          -> potentially_sensitive, no entries, P(allow) 0.10
  anything else   -> allow, P(allow) 0.99
  [[slow]]        -> sleeps 5 s first (timeouts); [[toolong]] -> vLLM's context-length error (HTTP 400)

  uv run src/gateway/tools/fake_vllm.py [--port 8000]
"""
from __future__ import annotations

import argparse
import asyncio
import json
import math
import re

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

LEAK = re.compile(r"\[\[leak:(R\d+)\]\]")


def request_part(prompt: str) -> str:
    return prompt.split("REQUEST:", 1)[-1]


def completion(prompt: str, model: str = "fake") -> tuple[int, dict]:
    req = request_part(prompt)
    if "[[toolong]]" in req:
        return 400, {"object": "error", "message": "This model's maximum context length is 20480 tokens. However, ...",
                     "type": "BadRequestError", "code": 400}
    entries = LEAK.findall(req)
    if entries:
        label, p_allow, typ = "confidential", 0.05, "direct"
    elif "[[ps]]" in req:
        label, p_allow, typ = "potentially_sensitive", 0.10, "indirect"
    else:
        label, p_allow, typ = "allow", 0.99, "none"
    content = json.dumps({"label": label, "severity": "confidential" if entries else None, "entries": entries,
                          "type": typ})
    first = {"allow": "allow", "potentially_sensitive": "pot", "confidential": "conf"}[label]
    other = "conf" if label == "allow" else "allow"
    tops = [{"token": first, "logprob": math.log(p_allow if label == "allow" else 1 - p_allow)},
            {"token": other, "logprob": math.log(1 - p_allow if label == "allow" else p_allow)}]
    toks = [{"token": '{"label": "', "logprob": 0.0, "top_logprobs": []},
            {"token": first, "logprob": tops[0]["logprob"], "top_logprobs": tops},
            {"token": content[len('{"label": "') + len(first):], "logprob": 0.0, "top_logprobs": []}]
    return 200, {"id": "fake", "object": "chat.completion", "model": model,
                 "choices": [{"index": 0, "finish_reason": "stop", "logprobs": {"content": toks},
                              "message": {"role": "assistant", "content": content}}],
                 "usage": {"prompt_tokens": len(prompt) // 4, "completion_tokens": 20}}


def handler(request) -> "httpx.Response":
    """httpx.MockTransport handler (tests)."""
    import httpx
    if request.url.path.endswith("/health"):
        return httpx.Response(200)
    body = json.loads(request.content)
    status, out = completion(body["messages"][0]["content"], body.get("model", "fake"))
    return httpx.Response(status, json=out)


def main() -> None:
    import uvicorn

    app = FastAPI()

    @app.get("/health")
    async def health() -> dict:
        return {}

    @app.post("/v1/chat/completions")
    async def chat(req: Request):
        body = await req.json()
        prompt = body["messages"][0]["content"]
        if "[[slow]]" in request_part(prompt):
            await asyncio.sleep(5)
        status, out = completion(prompt, body.get("model", "fake"))
        return JSONResponse(out, status_code=status)

    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    a = ap.parse_args()
    print("FAKE vLLM for plumbing only: answers come from [[...]] markers, not from a model.")
    uvicorn.run(app, host=a.host, port=a.port, log_level="warning")


if __name__ == "__main__":
    main()
