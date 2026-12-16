"""Admin app: the admin UI's API and the built UI (ui/dist).

One local admin (password hash in the store, `cli.py set-admin-password`); OIDC and author/approver roles come later.
Every save of the register, policy or agent registry is a new version (gateway.store). Decision events are read-only
and hold no request text; `GET /api/events/{id}` explains one from its trace and the document versions it used.
Opt-in evidence (gateway.evidence) is decrypted only by `POST /api/events/{id}/evidence`, which logs every view.

Session: a signed, HttpOnly, SameSite=Strict cookie. Writes also need the header `X-SG-Admin: 1` (a custom header a
cross-site form can't send). Bind to localhost; put TLS in front before exposing it.

Decision export for a SIEM or another tool: `GET /api/v1/decisions` and `GET /api/v1/decisions/{id}`, with an API key
the admin creates in the UI (`Authorization: Bearer sgk_...`). A key can only read decisions: the same fields as the
decision log, never request text or evidence, and it can't call the admin API (that takes the session cookie only).
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import math
import re
import secrets
import statistics
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx
import yaml
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel

from gateway import evidence as evd
from gateway import policy as pol
from gateway import rules as rl
from gateway.auth import check_password
from gateway.config import Config
from gateway.store import Store

COOKIE = "sg_admin"
SESSION_S = 8 * 3600
SEVERITIES = ["potentially_sensitive", "confidential", "strictly_confidential"]
ENTRY_ID = re.compile(r"^R\d+$")
KEY_PREFIX = "sgk_"
KEY_SCOPES = ["decisions:read"]  # the only scope: evidence and settings are never readable with a key


def key_hash(secret: str) -> str:
    """Keys are 256 random bits, so a plain SHA-256 is enough (no slow password hash needed)."""
    return hashlib.sha256(secret.encode()).hexdigest()


TAXONOMY = Path(__file__).resolve().parent / "taxonomy"  # the vocabulary the models were trained with


def taxonomy() -> dict:
    t = yaml.safe_load((TAXONOMY / "audiences_destinations.yaml").read_text())
    cats = yaml.safe_load((TAXONOMY / "categories.yaml").read_text())
    names = cats.get("categories", cats)
    names = [c["id"] if isinstance(c, dict) else c for c in names] if isinstance(names, list) else list(names)
    return {"audiences": t["allowed_audiences"], "destinations": t["allowed_destinations"], "categories": names,
            "severities": SEVERITIES}


class Login(BaseModel):
    password: str


class PatternTest(BaseModel):
    patterns: list[dict]
    text: str


class NewKey(BaseModel):
    name: str
    expires_days: int | None = None  # None: no expiry


def create_app(cfg: Config) -> FastAPI:
    app = FastAPI(title="SenstvyGuard admin", docs_url=None, redoc_url=None)
    store = Store(cfg.db_path)
    secret = (store.get_setting("session_secret") or "").encode()
    if not secret:
        secret = secrets.token_hex(32).encode()
        store.set_setting("session_secret", secret.decode())
    tax = taxonomy()
    evidence_key = cfg.evidence_key
    decide_url = cfg.raw["admin"].get("decide_url", "http://127.0.0.1:8700")

    def sign(exp: int) -> str:
        return f"{exp}.{hmac.new(secret, str(exp).encode(), hashlib.sha256).hexdigest()}"

    def valid(token: str | None) -> bool:
        try:
            exp, sig = (token or "").split(".")
            return int(exp) > time.time() and hmac.compare_digest(sign(int(exp)), token)
        except ValueError:
            return False

    def user(req: Request) -> str:
        if not valid(req.cookies.get(COOKIE)):
            raise HTTPException(401, "login required")
        if req.method not in ("GET", "HEAD") and req.headers.get("x-sg-admin") != "1":
            raise HTTPException(403, "missing X-SG-Admin header")
        return "admin"

    # ------------------------------------------------------------------ session
    @app.post("/api/login")
    def login(body: Login, response: Response) -> dict:
        stored = store.get_setting("admin_password")
        if not stored:
            raise HTTPException(503, "no admin password set: run `uv run src/gateway/cli.py set-admin-password`")
        if not check_password(body.password, stored):
            time.sleep(1)
            raise HTTPException(401, "wrong password")
        response.set_cookie(COOKIE, sign(int(time.time()) + SESSION_S), max_age=SESSION_S, httponly=True,
                            samesite="strict", secure=False, path="/")
        return {"user": "admin"}

    @app.post("/api/logout")
    def logout(response: Response) -> dict:
        response.delete_cookie(COOKIE, path="/")
        return {}

    @app.get("/api/me")
    def me(u: str = Depends(user)) -> dict:
        return {"user": u}

    @app.get("/api/meta")
    def meta(u: str = Depends(user)) -> dict:
        return {**tax, "actions": list(pol.ACTIONS), "modes": list(pol.MODES), "decoders": cfg.decoder_names(),
                "model_classes": list(pol.MODEL_CLASSES), "traffic": list(pol.TRAFFIC)}

    # ------------------------------------------------------------------ overview + events
    @app.get("/api/overview")
    async def overview(hours: float = 24, u: str = Depends(user)) -> dict:
        ev = store.events(limit=100_000, since=time.time() - hours * 3600)
        count = lambda key: {k: sum(1 for e in ev if e[key] == k) for k in sorted({e[key] for e in ev if e[key]})}
        enc_used = [e for e in ev if e["s_enc"] is not None]
        tot = sorted(e["lat_total"] for e in ev if e["lat_total"] is not None)
        l3 = sorted(e["lat_l3"] for e in ev if e["lat_l3"] is not None)
        q = lambda xs, p: round(xs[min(len(xs) - 1, math.ceil(p * len(xs)) - 1)], 1) if xs else None
        try:
            async with httpx.AsyncClient(timeout=6) as c:  # longer than the decide app's 3 s decoder checks
                health = (await c.get(decide_url + "/health")).json()
        except (httpx.HTTPError, ValueError):
            health = {"ok": False}
        return {"hours": hours, "requests": len(ev), "actions": count("action"), "layers": count("layer"),
                "channels": count("channel"), "fail_closed": sum(1 for e in ev if e["layer"] == "fail_closed"),
                "encoder_cleared": sum(1 for e in enc_used if e["layer"] == "L2"), "encoder_scored": len(enc_used),
                "latency_ms": {"total_p50": q(tot, .5), "total_p95": q(tot, .95), "decoder_p50": q(l3, .5),
                               "decoder_p95": q(l3, .95), "decoder_mean": round(statistics.mean(l3), 1) if l3 else None},
                "top_entries": sorted(((k, v) for k, v in _entry_counts(ev).items()), key=lambda x: -x[1])[:10],
                "versions": {k: store.active_version(k) for k in ("register", "policy", "agents")},
                "health": health}

    @app.get("/api/events")
    def events(limit: int = 100, offset: int = 0, action: str | None = None, channel: str | None = None,
               layer: str | None = None, flagged: bool = False, u: str = Depends(user)) -> dict:
        return {"events": store.events(limit=min(limit, 1000), offset=offset, action=action, channel=channel,
                                       layer=layer, flagged=flagged)}

    @app.get("/api/events/{eid}")
    def event_detail(eid: str, u: str = Depends(user)) -> dict:
        """One decision with what it used: the entries it names as they were in its register version, the agent
        record and the policy of their versions, and whether evidence is stored."""
        ev = store.event(eid)
        if ev is None:
            raise HTTPException(404, "no such decision")
        reg = store.version("register", ev["register_version"]) if ev["register_version"] else None
        by_id = {e["id"]: e for e in (reg or {}).get("entries") or []}
        trace = ev.get("trace") or {}
        dec_ids = [x for pt in trace.get("parts") or [] for x in ((pt.get("decoder") or {}).get("entries") or [])]
        pat_ids = [p["entry"] for p in (trace.get("rules") or {}).get("patterns") or [] if p.get("entry")]
        names = list(dict.fromkeys(list(ev["entries"]) + dec_ids + list(ev["rule_aliases"]) + pat_ids))
        entries = []
        for x in names:
            e = by_id.get(x)
            sources = [k for k, ids in (("policy", ev["entries"]), ("decoder", dec_ids), ("alias_rule", ev["rule_aliases"]),
                                        ("pattern", pat_ids)) if x in ids]
            entries.append({**(e or {"id": x, "missing": True}), "sources": sources})
        agents = store.version("agents", ev["agents_version"]) if ev["agents_version"] else None
        agent = next((a for a in (agents or {}).get("agents") or [] if a["id"] == ev["agent_id"]), None) \
            if ev["agent_id"] else None
        policy = pol.with_defaults(store.version("policy", ev["policy_version"]) if ev["policy_version"] else None)
        has_evidence = bool(ev["evidence"]) and store.evidence(eid) is not None
        return {"event": ev, "entries": entries, "agent": agent, "agent_registered": agent is not None,
                "policy": policy, "evidence": {"stored": has_evidence, "was_stored": bool(ev["evidence"]),
                                               "status": trace.get("evidence"),
                                               "enabled_now": pol.with_defaults((store.active("policy") or (0, None))[1])
                                               ["evidence"]["enabled"],
                                               "views": len(store.evidence_accesses(eid))}}

    @app.post("/api/events/{eid}/evidence")
    def event_evidence(eid: str, u: str = Depends(user)) -> dict:
        """Decrypt a decision's evidence. Every call is logged (evidence_access), also when nothing is returned."""
        store.log_evidence_access(u, eid)
        row = store.evidence(eid)
        if row is None:
            raise HTTPException(404, "no evidence for this decision (not stored, or expired)")
        if evidence_key is None:
            raise HTTPException(503, f"evidence key not set ({cfg.raw.get('evidence_key_env')})")
        try:
            payload = evd.decrypt(evidence_key, eid, row["nonce"], row["ciphertext"])
        except Exception as e:  # noqa: BLE001 - wrong key or tampered row
            raise HTTPException(500, f"evidence can't be decrypted ({type(e).__name__}): was the key changed?") from e
        return {"evidence": payload, "created_at": row["created_at"], "expires_at": row["expires_at"]}

    # ------------------------------------------------------------------ documents (shared)
    def active(kind: str, empty: dict) -> tuple[int | None, dict]:
        a = store.active(kind)
        return (a[0], a[1]) if a else (None, copy.deepcopy(empty))

    def versions_routes(kind: str) -> None:
        @app.get(f"/api/{kind}/versions", name=f"{kind}_versions")
        def versions(u: str = Depends(user)) -> dict:
            return {"versions": store.versions(kind)}

        @app.get(f"/api/{kind}/versions/{{v}}", name=f"{kind}_version")
        def version(v: int, u: str = Depends(user)) -> dict:
            body = store.version(kind, v)
            if body is None:
                raise HTTPException(404)
            return {"version": v, "body": body}

        @app.post(f"/api/{kind}/activate/{{v}}", name=f"{kind}_activate")
        def activate(v: int, u: str = Depends(user)) -> dict:
            body = store.version(kind, v)
            if body is None:
                raise HTTPException(404)
            return {"version": store.save(kind, body, author=u, note=f"re-activated v{v}")}

    for kind in ("register", "policy", "agents"):
        versions_routes(kind)

    # ------------------------------------------------------------------ register
    EMPTY_REGISTER = {"company_id": None, "company_name": None, "entries": []}

    def check_entry(e: dict) -> dict:
        errs = []
        if not ENTRY_ID.match(str(e.get("id", ""))):
            errs.append("id: R<number>")
        for k in ("name", "description"):
            if not str(e.get(k) or "").strip():
                errs.append(f"{k}: required")
        if e.get("severity") not in SEVERITIES:
            errs.append(f"severity: one of {SEVERITIES}")
        if e.get("category") not in tax["categories"]:
            errs.append("category: one of the taxonomy categories")
        for k, allowed in (("allowed_audiences", tax["audiences"]), ("allowed_destinations", tax["destinations"])):
            vals = e.get(k) or []
            if not vals or any(v not in allowed for v in vals):
                errs.append(f"{k}: one or more of the taxonomy values")
        for k in ("aliases", "public_facts"):
            if not isinstance(e.get(k) or [], list):
                errs.append(f"{k}: a list")
        if errs:
            raise HTTPException(422, "; ".join(errs))
        keep = ("id", "name", "aliases", "category", "severity", "description", "public_facts", "allowed_audiences",
                "allowed_destinations", "owner", "review_by", "public")
        out = {k: e.get(k) for k in keep if e.get(k) is not None}
        out["aliases"] = [a.strip() for a in out.get("aliases") or [] if a.strip()]
        out["public_facts"] = [f.strip() for f in out.get("public_facts") or [] if f.strip()]
        return out

    @app.get("/api/register")
    def get_register(u: str = Depends(user)) -> dict:
        v, body = active("register", EMPTY_REGISTER)
        return {"version": v, **body}

    @app.post("/api/register/entries")
    def create_entry(entry: dict, u: str = Depends(user)) -> dict:
        v, body = active("register", EMPTY_REGISTER)
        used = [int(e["id"][1:]) for e in body["entries"] if ENTRY_ID.match(e["id"])]
        entry = check_entry({**entry, "id": f"R{max(used, default=0) + 1}"})
        body["entries"].append(entry)
        return {"version": store.save("register", body, author=u, note=f"added {entry['id']}"), "entry": entry}

    @app.put("/api/register/entries/{eid}")
    def update_entry(eid: str, entry: dict, u: str = Depends(user)) -> dict:
        v, body = active("register", EMPTY_REGISTER)
        idx = next((i for i, e in enumerate(body["entries"]) if e["id"] == eid), None)
        if idx is None:
            raise HTTPException(404, f"no entry {eid}")
        body["entries"][idx] = check_entry({**entry, "id": eid})
        return {"version": store.save("register", body, author=u, note=f"edited {eid}"), "entry": body["entries"][idx]}

    @app.post("/api/register/entries/{eid}/public")
    def mark_public(eid: str, flag: dict, u: str = Depends(user)) -> dict:
        """Mark public instead of delete: a public entry is no longer sent to the decoder or matched."""
        v, body = active("register", EMPTY_REGISTER)
        e = next((e for e in body["entries"] if e["id"] == eid), None)
        if e is None:
            raise HTTPException(404, f"no entry {eid}")
        e["public"] = bool(flag.get("public", True))
        if not e["public"]:
            e.pop("public")
        note = f"{'marked public' if flag.get('public', True) else 'unmarked public'}: {eid}"
        return {"version": store.save("register", body, author=u, note=note)}

    @app.post("/api/register/import")
    def import_register(payload: dict, u: str = Depends(user)) -> dict:
        try:
            data = yaml.safe_load(payload.get("yaml") or "")
        except yaml.YAMLError as e:
            raise HTTPException(422, f"YAML: {e}") from e
        entries = data.get("register") if isinstance(data, dict) else data
        if not isinstance(entries, list):
            raise HTTPException(422, "expected a company file (with `register:`) or a list of entries")
        checked = [check_entry(e) for e in entries]
        if len({e["id"] for e in checked}) != len(checked):
            raise HTTPException(422, "duplicate entry ids")
        body = {"company_id": (data.get("company_id") if isinstance(data, dict) else None),
                "company_name": ((data.get("company_name") or (data.get("profile") or {}).get("name"))
                                 if isinstance(data, dict) else None),
                "entries": checked}
        return {"version": store.save("register", body, author=u, note="imported YAML")}

    # ------------------------------------------------------------------ policy
    @app.get("/api/policy")
    def get_policy(u: str = Depends(user)) -> dict:
        v, body = active("policy", {})
        return {"version": v, "policy": pol.with_defaults(body)}

    @app.put("/api/policy")
    def put_policy(body: dict, u: str = Depends(user)) -> dict:
        p = pol.with_defaults(body.get("policy"))
        errs = pol.validate_policy(p, cfg.decoder_names())
        reg = {e["id"] for e in active("register", EMPTY_REGISTER)[1]["entries"]}
        for x in p.get("patterns") or []:
            if isinstance(x, dict) and x.get("entry") and x["entry"] not in reg:
                errs.append(f"pattern '{x.get('name')}'.entry: {x['entry']} is not in the active register")
        if p["evidence"]["enabled"] and evidence_key is None:
            errs.append(f"evidence.enabled: set the key first ({cfg.raw.get('evidence_key_env')}, "
                        "openssl rand -base64 32) for the admin and decide services")
        if errs:
            raise HTTPException(422, "; ".join(errs))
        return {"version": store.save("policy", p, author=u, note=body.get("note") or "edited")}

    @app.post("/api/patterns/test")
    def test_patterns(body: PatternTest, u: str = Depends(user)) -> dict:
        """Which of the given (unsaved) patterns match a sample text: the Policy page's test box. Nothing is stored."""
        if len(body.text) > 100_000:
            raise HTTPException(422, "text: at most 100,000 characters")
        errs = pol.validate_patterns(body.patterns)
        if errs:
            raise HTTPException(422, "; ".join(errs))
        return {"matches": rl.pattern_matches(rl.compile_patterns(body.patterns), body.text),
                "credentials": rl.credential_hits(body.text)}

    # ------------------------------------------------------------------ agents
    def check_agent(a: dict) -> dict:
        if not str(a.get("id") or "").strip() or not str(a.get("name") or "").strip():
            raise HTTPException(422, "id and name: required")
        if a.get("on_flag") not in ("route_safe", "block"):
            raise HTTPException(422, "on_flag: route_safe or block")
        keep = ("id", "name", "type", "owner", "purpose", "tools", "side_effect_tools", "on_flag")
        out = {k: a.get(k) for k in keep if a.get(k) is not None}
        for k in ("tools", "side_effect_tools"):
            out[k] = [t.strip() for t in out.get(k) or [] if t.strip()]
        return out

    @app.get("/api/agents")
    def get_agents(u: str = Depends(user)) -> dict:
        v, body = active("agents", {"agents": []})
        return {"version": v, **body}

    @app.put("/api/agents/{aid}")
    def put_agent(aid: str, agent: dict, u: str = Depends(user)) -> dict:
        v, body = active("agents", {"agents": []})
        agent = check_agent({**agent, "id": aid})
        agents = [a for a in body["agents"] if a["id"] != aid]
        new = len(agents) == len(body["agents"])
        idx = next((i for i, a in enumerate(body["agents"]) if a["id"] == aid), len(agents))
        agents.insert(idx, agent)
        note = f"{'added' if new else 'edited'} {aid}"
        return {"version": store.save("agents", {"agents": agents}, author=u, note=note), "agent": agent}

    @app.delete("/api/agents/{aid}")
    def delete_agent(aid: str, u: str = Depends(user)) -> dict:
        v, body = active("agents", {"agents": []})
        agents = [a for a in body["agents"] if a["id"] != aid]
        if len(agents) == len(body["agents"]):
            raise HTTPException(404)
        return {"version": store.save("agents", {"agents": agents}, author=u, note=f"removed {aid}")}

    # ------------------------------------------------------------------ API keys (admin) + decision export (key holders)
    @app.get("/api/keys")
    def list_keys(u: str = Depends(user)) -> dict:
        return {"keys": store.api_keys(), "scopes": KEY_SCOPES}

    @app.post("/api/keys")
    def create_key(body: NewKey, u: str = Depends(user)) -> dict:
        """The key is returned once, here; the store keeps only its hash."""
        name = body.name.strip()
        if not name or len(name) > 80:
            raise HTTPException(422, "name: required, at most 80 characters")
        if body.expires_days is not None and not 1 <= body.expires_days <= 3650:
            raise HTTPException(422, "expires_days: 1 to 3650, or empty for no expiry")
        secret = KEY_PREFIX + secrets.token_urlsafe(32)
        expires = time.time() + body.expires_days * 86400 if body.expires_days else None
        key = store.add_api_key(name, secret[:12], key_hash(secret), KEY_SCOPES, author=u, expires_at=expires)
        return {"key": key, "secret": secret}

    @app.delete("/api/keys/{kid}")
    def revoke_key(kid: str, u: str = Depends(user)) -> dict:
        if not store.revoke_api_key(kid):
            raise HTTPException(404, "no such active key")
        return {"key": store.api_key(kid)}

    def key_holder(req: Request) -> dict:
        scheme, _, token = (req.headers.get("authorization") or "").partition(" ")
        token = token.strip()
        key = store.api_key_by_hash(key_hash(token)) if scheme.lower() == "bearer" and token.startswith(KEY_PREFIX) else None
        if key is None or key["revoked_at"] or (key["expires_at"] and key["expires_at"] < time.time()):
            raise HTTPException(401, "a valid API key is required (Authorization: Bearer sgk_...)",
                                headers={"WWW-Authenticate": "Bearer"})
        store.touch_api_key(key["id"])
        return key

    def exported(ev: dict) -> dict:
        """A decision as the API returns it: the decision log's fields plus an ISO 8601 time. No text."""
        return {"seq": ev.get("seq"), "time": datetime.fromtimestamp(ev["ts"], timezone.utc).isoformat(), **ev}

    @app.get("/api/v1/decisions")
    def export_decisions(after: int = 0, since: float | None = None, limit: int = 100, action: str | None = None,
                         channel: str | None = None, layer: str | None = None, flagged: bool = False,
                         k: dict = Depends(key_holder)) -> dict:
        """Oldest first. Poll with `after` = the last response's `next_after` to get only new decisions."""
        limit = max(1, min(limit, 1000))
        rows = store.events_after(after, limit=limit + 1, since=since, flagged=flagged, action=action,
                                  channel=channel, layer=layer)
        page = rows[:limit]
        return {"decisions": [exported(e) for e in page], "next_after": page[-1]["seq"] if page else after,
                "has_more": len(rows) > limit}

    @app.get("/api/v1/decisions/{eid}")
    def export_decision(eid: str, k: dict = Depends(key_holder)) -> dict:
        ev = store.event(eid)
        if ev is None:
            raise HTTPException(404, "no such decision")
        return {"decision": exported(ev)}

    # ------------------------------------------------------------------ UI
    ui = cfg.root / cfg.raw["admin"].get("ui_dir", "ui/dist")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        if path.startswith("api/"):
            raise HTTPException(404)
        f = (ui / path).resolve()
        if path and f.is_file() and f.is_relative_to(ui.resolve()):
            return FileResponse(f)
        index = ui / "index.html"
        if not index.exists():
            return Response("UI not built: cd ui && npm ci && npm run build", media_type="text/plain", status_code=503)
        return FileResponse(index)

    return app


def _entry_counts(ev: list[dict]) -> dict[str, int]:
    out: dict[str, int] = {}
    for e in ev:
        for x in e.get("entries") or []:
            out[x] = out.get(x, 0) + 1
    return out
