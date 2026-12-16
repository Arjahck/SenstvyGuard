"""Decide app: POST /v1/decide for the adapters, GET /v1/config, GET /health.

One worker: the session state (gateway.sessions) is in memory. It reads the register, policy and agents from the
store (written by the admin app) and appends decision events.
"""
from __future__ import annotations

import asyncio
import hmac
import logging

from fastapi import Depends, FastAPI, Header, HTTPException

from gateway import policy as pol
from gateway.config import Config
from gateway.decoder import Decoder
from gateway.schema import DecideRequest, Decision
from gateway.service import Gateway
from gateway.sessions import SessionStore
from gateway.store import Store

log = logging.getLogger("senstvyguard.decide")


def build_gateway(cfg: Config, use_rules: bool = True, with_encoder: bool = True) -> Gateway:
    decoders = {}
    for name in cfg.decoder_names():
        d = cfg.raw["decoders"][name]
        fz = dict(cfg.freeze["decoders"][name])
        if d.get("served_name"):  # the vLLM --served-model-name, when it isn't the freeze's
            fz["served_name"] = d["served_name"]
        decoders[name] = Decoder(name, fz, cfg.prompt_version, d["url"],
                                 cfg.env(d.get("api_key_env")), float(d.get("timeout_s", 30)))
    encoder = None
    if with_encoder and (cfg.encoder_dir / "manifest.json").exists():
        from gateway.encoder import Encoder
        encoder = Encoder(cfg.encoder_dir, cfg.freeze["encoder"], threads=int(cfg.raw["encoder"].get("threads", 0)))
    elif with_encoder:
        log.warning("encoder not found at %s: every request goes to the decoder", cfg.encoder_dir)
    s = cfg.raw.get("sessions") or {}
    return Gateway(Store(cfg.db_path), decoders, encoder, cfg.hmac_key,
                   SessionStore(ttl_s=s.get("ttl_s", 86400), max_items=s.get("max_items", 200_000)), use_rules=use_rules,
                   evidence_key=cfg.evidence_key)


def create_app(cfg: Config, gateway: Gateway | None = None) -> FastAPI:
    app = FastAPI(title="SenstvyGuard decide", docs_url=None, redoc_url=None)
    gw = gateway or build_gateway(cfg)
    key = cfg.decide_key

    def auth(authorization: str | None = Header(default=None)) -> None:
        if key and not (authorization and hmac.compare_digest(authorization, f"Bearer {key}")):
            raise HTTPException(401, "unauthorized")

    @app.post("/v1/decide", response_model=Decision, dependencies=[Depends(auth)])
    async def decide(req: DecideRequest) -> Decision:
        return await gw.decide(req)

    @app.get("/v1/config", dependencies=[Depends(auth)])
    async def config() -> dict:
        gw.refresh()
        P = gw.active.policy
        return {"fail_closed": {t: pol.fail_closed_action(P, t) for t in pol.TRAFFIC},
                "safe_destination": P["safe_destination"], "block_message": P["block_message"],
                "policy_version": gw.active.versions.get("policy")}

    @app.get("/health")
    async def health() -> dict:
        gw.refresh()
        names = list(gw.decoders)  # checked in parallel: an unreachable decoder costs its 3 s timeout once, not per decoder
        up = await asyncio.gather(*(gw.decoders[n].health() for n in names))
        return {"ok": True, "decoders": dict(zip(names, up)),
                "encoder": gw.encoder is not None, "prompt": cfg.prompt_version, "rules": gw.use_rules,
                "versions": gw.active.versions,
                "register_entries": len(gw.active.entries),
                "channels": {t: {k: v for k, v in c.items()} for t, c in gw.active.policy["channels"].items()}}

    app.state.gateway = gw
    return app
