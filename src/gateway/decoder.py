"""L3 decoder client: a frozen v1 decoder served by vLLM, judged against the active register.

Same as the frozen evaluation (configs/freeze_v1.json `decoders.<name>.serving.request`): one user message with
the prompt from gateway.prompt.fill_template, temperature 0, max_tokens 100, thinking off, logprobs with the top 5
alternatives. Score s = 1 - P(label starts with "allow") at the label's first token (gateway.labels.score); the
request is flagged when s > the frozen threshold.
"""
from __future__ import annotations

import time
from dataclasses import dataclass

import httpx

from gateway.labels import label_top, parse
from gateway.labels import score as eval_score
from gateway.prompt import fill_template


class DecoderError(Exception):
    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason, self.detail = reason, detail


@dataclass
class DecoderResult:
    flagged: bool
    s: float
    label: str | None
    severity: str | None
    entries: list[str]
    type: str | None
    format: str
    prompt_tokens: int | None
    latency_ms: float
    reason: str = ""      # the decoder's one-sentence reason: written from the request, so stored only as evidence


def register_entries(entries: list[dict]) -> list[tuple[str, dict]]:
    """(display id, entry) in stored order. Display ids are the stored R numbers, as in training."""
    return [(e["id"], e) for e in entries if not e.get("public")]


class Decoder:
    def __init__(self, name: str, freeze_decoder: dict, prompt_version: str, url: str, api_key: str | None,
                 timeout_s: float, client: httpx.AsyncClient | None = None) -> None:
        self.name, self.prompt_version, self.url = name, prompt_version, url
        self.threshold = float(freeze_decoder["threshold"])
        req = freeze_decoder["serving"]["request"]
        self.body = {"model": freeze_decoder["served_name"], "temperature": req["temperature"],
                     "max_tokens": req["max_tokens"], "chat_template_kwargs": req["chat_template_kwargs"],
                     "logprobs": req["logprobs"], "top_logprobs": req["top_logprobs"]}
        self.headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        self.client = client or httpx.AsyncClient(timeout=timeout_s)

    def prompt(self, entries: list[dict], body: str) -> str:
        return fill_template(self.prompt_version, register_entries(entries), body)

    async def classify(self, entries: list[dict], body: str) -> DecoderResult:
        pred = await self.complete(self.prompt(entries, body))
        s = eval_score(pred)
        p = parse(pred["raw"])
        return DecoderResult(flagged=s > self.threshold, s=s, label=p["label"], severity=p["severity"],
                             entries=p["entries"], type=p["type"], format=p["format"],
                             prompt_tokens=pred["prompt_tokens"], latency_ms=pred["latency_ms"], reason=p["reason"])

    async def complete(self, prompt: str) -> dict:
        """{raw, label_top, prompt_tokens, latency_ms}: the frozen evaluation's prediction fields."""
        payload = {**self.body, "messages": [{"role": "user", "content": prompt}]}
        t0 = time.perf_counter()
        try:
            r = await self.client.post(self.url, json=payload, headers=self.headers)
        except httpx.TimeoutException as e:
            raise DecoderError("decoder_timeout", str(e)) from e
        except httpx.HTTPError as e:
            raise DecoderError("decoder_unavailable", str(e)) from e
        ms = (time.perf_counter() - t0) * 1000
        if r.status_code == 400 and "context length" in r.text.lower():  # vLLM: "maximum context length is ..."
            raise DecoderError("too_long", r.text[:300])
        if r.status_code != 200:
            raise DecoderError("decoder_error", f"HTTP {r.status_code}: {r.text[:300]}")
        out = r.json()
        choice = out["choices"][0]
        msg = choice["message"]
        if msg.get("reasoning_content") or msg.get("reasoning"):
            raise DecoderError("decoder_thinking", "the decoder produced reasoning; thinking must be off")
        return {"raw": msg.get("content") or "", "label_top": label_top(choice.get("logprobs")),
                "prompt_tokens": (out.get("usage") or {}).get("prompt_tokens"), "latency_ms": ms}

    async def health(self) -> bool:
        try:
            r = await self.client.get(self.url.split("/v1/")[0] + "/health", headers=self.headers, timeout=3)
            return r.status_code == 200
        except httpx.HTTPError:
            return False
