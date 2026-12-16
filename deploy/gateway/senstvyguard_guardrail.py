"""SenstvyGuard for LiteLLM: a LiteLLM custom guardrail that asks the decision service and enforces its answer.

Thin by design: no classifier runs here, and normalization lives in the service. Pinned to LiteLLM
1.108.29 (LTS); overrides only the async_* hooks (overriding apply_guardrail would make LiteLLM skip them).

Pre-call (runs before the router picks a deployment):
  allow       -> the request goes on unchanged
  warn        -> goes on; the decision is logged by the service (header x-senstvyguard-warning, best effort)
  route_safe  -> data["model"] = the safe destination (a model_name in model_list, e.g. "sg-safe"); provider-specific
                 history items (thinking blocks, reasoning items) are stripped first
  block       -> HTTP 403 with a generic message
Fail-closed: if the service can't answer, the policy's fail_closed_action applies (cached from the last answer or
GET /v1/config; block if never reached). Our own try/except decides, not LiteLLM's defaults.

Post-call (non-streamed responses of switched requests): a tool call with the same name and arguments as one already
in the history is logged, and blocked (HTTP 409) when the tool has side effects.

Config (litellm_config.yaml):
  guardrails:
    - guardrail_name: senstvyguard
      litellm_params:
        guardrail: senstvyguard_guardrail.SenstvyGuard
        mode: [pre_call, post_call]
        default_on: true
        decision_url: os.environ/SG_DECIDE_URL
        decision_key: os.environ/SG_DECIDE_KEY
"""
from __future__ import annotations

import json
import logging
import time

import httpx
from fastapi import HTTPException
from litellm.integrations.custom_guardrail import CustomGuardrail

log = logging.getLogger("senstvyguard")

APIS = {"acompletion": "openai_chat", "completion": "openai_chat", "anthropic_messages": "anthropic_messages",
        "aresponses": "openai_responses", "responses": "openai_responses"}
BODY_KEYS = {"openai_chat": ("messages", "tools", "functions"), "anthropic_messages": ("messages", "system", "tools"),
             "openai_responses": ("input", "instructions", "tools")}
GENERIC_BLOCK = "This request was stopped by your company's confidentiality policy."


def _attr(obj, name):
    return getattr(obj, name, None) if obj is not None else None


class SenstvyGuard(CustomGuardrail):
    def __init__(self, decision_url: str | None = None, decision_key: str | None = None,
                 decision_timeout_s: float = 30.0, **kwargs) -> None:
        self.decision_url = (decision_url or "http://host.docker.internal:8700").rstrip("/")
        self.headers = {"Authorization": f"Bearer {decision_key}"} if decision_key else {}
        self.client = httpx.AsyncClient(timeout=decision_timeout_s)
        self.fail_closed = {"chat": "block", "agents": "block"}  # until the service tells us otherwise
        self.safe_model: str | None = None
        self.block_message = GENERIC_BLOCK
        self._config_at = 0.0
        super().__init__(**kwargs)

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def identity(k) -> dict:
        meta = {**(_attr(k, "team_metadata") or {}), **(_attr(k, "metadata") or {})}
        return {"key_alias": _attr(k, "key_alias"), "user_id": _attr(k, "user_id"), "team_id": _attr(k, "team_id"),
                "team_alias": _attr(k, "team_alias"),
                "metadata": {x: meta[x] for x in ("sg_groups", "sg_agent_id", "sg_department") if x in meta}}

    @staticmethod
    def run_id(data: dict) -> str | None:
        for src in ((data.get("proxy_server_request") or {}).get("headers") or {},
                    (data.get("metadata") or {}).get("headers") or {}):
            for k, v in src.items():
                if k.lower() == "x-sg-run-id":
                    return str(v)
        return None

    @staticmethod
    def traffic_guess(data: dict, ident: dict) -> str:
        if ident["metadata"].get("sg_agent_id") or data.get("tools"):
            return "agents"
        return "chat"

    async def refresh_config(self) -> None:
        if time.time() - self._config_at < 60:
            return
        try:
            r = await self.client.get(self.decision_url + "/v1/config", headers=self.headers, timeout=3)
            if r.status_code == 200:
                c = r.json()
                self.fail_closed.update(c.get("fail_closed") or {})
                self.safe_model = c.get("safe_destination") or self.safe_model
                self.block_message = c.get("block_message") or self.block_message
                self._config_at = time.time()
        except (httpx.HTTPError, ValueError):
            pass

    def block(self, message: str | None = None, status: int = 403):
        raise HTTPException(status_code=status, detail={"error": message or self.block_message,
                                                        "type": "senstvyguard_policy"})

    @staticmethod
    def clean_for_switch(data: dict, api: str) -> None:
        """Strip history items tied to the first provider before another model takes over."""
        if api == "anthropic_messages":
            for m in data.get("messages") or []:
                if isinstance(m.get("content"), list):
                    m["content"] = [b for b in m["content"] if b.get("type") not in ("thinking", "redacted_thinking")]
        elif api == "openai_responses" and isinstance(data.get("input"), list):
            data["input"] = [it for it in data["input"] if it.get("type") != "reasoning"]
        else:
            for m in data.get("messages") or []:
                for k in ("reasoning_content", "thinking_blocks"):
                    m.pop(k, None)

    # ------------------------------------------------------------------ pre-call
    async def async_pre_call_hook(self, user_api_key_dict, cache, data: dict, call_type):
        api = APIS.get(call_type)
        if api is None:  # embeddings, images, ...: not chat traffic
            return data
        ident = self.identity(user_api_key_dict)
        traffic = self.traffic_guess(data, ident)
        req = {"api": api, "model": data.get("model"), "identity": ident, "run_id": self.run_id(data),
               "body": {k: data[k] for k in BODY_KEYS[api] if k in data}}
        try:
            r = await self.client.post(self.decision_url + "/v1/decide", json=req, headers=self.headers)
            r.raise_for_status()
            d = r.json()
        except (httpx.HTTPError, ValueError) as e:
            await self.refresh_config()
            action = self.fail_closed.get(traffic, "block")
            log.error("senstvyguard: decision service unavailable (%s); fail-closed: %s", type(e).__name__, action)
            if action == "route_safe" and self.safe_model:
                self.clean_for_switch(data, api)
                data["model"] = self.safe_model
                return data
            self.block()
        self.fail_closed[d["traffic"]] = d["fail_closed_action"]
        meta = data.setdefault("metadata", {})
        meta["senstvyguard"] = {"decision_id": d["decision_id"], "action": d["action"], "layer": d["layer"],
                                "routed": d["action"] == "route_safe", "traffic": d["traffic"],
                                "side_effect_tools": d.get("side_effect_tools") or []}
        if d["action"] == "block":
            self.block(d.get("message"))
        if d["action"] == "route_safe":
            if not d.get("target_model"):
                self.block(d.get("message"))
            self.safe_model = d["target_model"]
            self.clean_for_switch(data, api)
            data["model"] = d["target_model"]
        return data

    # ------------------------------------------------------------------ post-call
    async def async_post_call_success_hook(self, data: dict, user_api_key_dict, response):
        sg = (data.get("metadata") or {}).get("senstvyguard") or {}
        if sg.get("action") == "warn":
            try:
                response._hidden_params.setdefault("additional_headers", {})["x-senstvyguard-warning"] = sg["decision_id"]
            except AttributeError:
                pass
        if not sg.get("routed"):
            return response
        try:
            calls = [c for ch in response.choices for c in (ch.message.tool_calls or [])]
        except AttributeError:
            return response
        if not calls:
            return response
        seen = set()
        for m in data.get("messages") or []:
            for c in m.get("tool_calls") or []:
                fn = c.get("function") or {}
                seen.add((fn.get("name"), _canon(fn.get("arguments"))))
        for c in calls:
            key = (c.function.name, _canon(c.function.arguments))
            if key in seen:
                log.warning("senstvyguard: decision %s: the safe model repeats tool call %s", sg.get("decision_id"),
                            c.function.name)
                if c.function.name in sg.get("side_effect_tools", []):
                    self.block(f"Stopped: the model repeated '{c.function.name}', which has side effects.", status=409)
        return response


def _canon(args) -> str:
    try:
        return json.dumps(json.loads(args) if isinstance(args, str) else args, sort_keys=True)
    except (TypeError, ValueError):
        return str(args)
