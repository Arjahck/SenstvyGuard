"""The decide and admin apps over HTTP (FastAPI test client; the decoder is the plumbing fake)."""
from __future__ import annotations

import httpx
import pytest
from fastapi.testclient import TestClient

from gateway import config as gconfig
from gateway.auth import hash_password
from gateway.decide_app import create_app as create_decide
from gateway.admin_app import create_app as create_admin
from gateway.decoder import Decoder
from gateway.service import Gateway
from gateway.store import Store
from gateway.tools import fake_vllm

from test_gateway import FREEZE_4B, REGISTER


@pytest.fixture
def cfg(tmp_path, monkeypatch):
    c = gconfig.load()
    c.raw = {**c.raw, "db": str(tmp_path / "sg.db"), "admin": {**c.raw["admin"], "ui_dir": str(tmp_path / "ui")}}
    monkeypatch.setenv("SG_DECIDE_KEY", "k123")
    return c


@pytest.fixture
def decide(cfg):
    store = Store(cfg.db_path)
    store.save("register", REGISTER)
    client = httpx.AsyncClient(transport=httpx.MockTransport(fake_vllm.handler))
    gw = Gateway(store, {"4b": Decoder("4b", FREEZE_4B, "decoder_v1", "http://fake/v1/chat/completions", None, 5,
                                       client=client)}, None, b"k")
    return TestClient(create_decide(cfg, gateway=gw))


def body(text, model="gpt-ext"):
    return {"api": "openai_chat", "model": model, "body": {"messages": [{"role": "user", "content": text}]},
            "identity": {"key_alias": "alice", "metadata": {"sg_groups": ["sales"]}}}


def test_decide_auth_and_actions(decide):
    assert decide.post("/v1/decide", json=body("hi")).status_code == 401
    h = {"Authorization": "Bearer k123"}
    r = decide.post("/v1/decide", json=body("hi"), headers=h).json()
    assert (r["action"], r["fail_closed_action"]) == ("allow", "block")
    r = decide.post("/v1/decide", json=body("[[leak:R3]]"), headers=h).json()
    assert (r["action"], r["target_model"]) == ("route_safe", "sg-safe")
    assert decide.get("/v1/config", headers=h).json()["fail_closed"] == {"chat": "block", "agents": "block"}


@pytest.fixture
def admin(cfg):
    Store(cfg.db_path).set_setting("admin_password", hash_password("correct horse"))
    return TestClient(create_admin(cfg))


def test_admin_login_and_csrf(admin):
    assert admin.get("/api/register").status_code == 401
    assert admin.post("/api/login", json={"password": "nope"}).status_code == 401
    assert admin.post("/api/login", json={"password": "correct horse"}).status_code == 200
    assert admin.get("/api/me").json() == {"user": "admin"}
    new = {"name": "Neues Projekt", "category": "product_rnd", "severity": "confidential", "description": "d",
           "aliases": ["NP-1"], "public_facts": [], "allowed_audiences": ["rnd"], "allowed_destinations": ["internal_model"]}
    assert admin.post("/api/register/entries", json=new).status_code == 403  # no X-SG-Admin header
    H = {"X-SG-Admin": "1"}
    r = admin.post("/api/register/entries", json=new, headers=H).json()
    assert r["entry"]["id"] == "R1" and r["version"] == 1
    r = admin.post("/api/register/entries", json=new, headers=H).json()
    assert r["entry"]["id"] == "R2"
    bad = admin.put("/api/register/entries/R2", json={**new, "severity": "secret"}, headers=H)
    assert bad.status_code == 422
    assert admin.post("/api/register/entries/R2/public", json={"public": True}, headers=H).json()["version"] == 3
    assert admin.get("/api/register").json()["entries"][1]["public"] is True
    assert admin.post("/api/register/activate/1", headers=H).json()["version"] == 4
    assert len(admin.get("/api/register").json()["entries"]) == 1


def test_admin_policy_and_agents(admin):
    admin.post("/api/login", json={"password": "correct horse"})
    H = {"X-SG-Admin": "1"}
    p = admin.get("/api/policy").json()["policy"]
    assert p["fail_closed_action"] == "block"
    p["fail_closed_action"] = "allow"
    assert admin.put("/api/policy", json={"policy": p}, headers=H).status_code == 422
    p["fail_closed_action"] = "route_safe"
    p["channels"]["agents"]["mode"] = "audit"
    assert admin.put("/api/policy", json={"policy": p, "note": "agents in audit"}, headers=H).status_code == 200
    assert admin.get("/api/policy/versions").json()["versions"][0]["note"] == "agents in audit"
    a = {"name": "Support bot", "owner": "sales", "tools": ["get_ticket", "send_email"],
         "side_effect_tools": ["send_email"], "on_flag": "block"}
    assert admin.put("/api/agents/agt-1", json=a, headers=H).json()["agent"]["id"] == "agt-1"
    assert admin.get("/api/agents").json()["agents"][0]["on_flag"] == "block"
    assert admin.get("/api/overview").json()["requests"] == 0
    assert admin.get("/").status_code == 503  # UI not built in this temp dir


def test_admin_event_detail_and_evidence(cfg, decide, admin, monkeypatch):
    h = {"Authorization": "Bearer k123"}
    did = decide.post("/v1/decide", json=body("[[leak:R1]]"), headers=h).json()["decision_id"]
    decide.post("/v1/decide", json=body("hi"), headers=h)
    admin.post("/api/login", json={"password": "correct horse"})
    H = {"X-SG-Admin": "1"}
    flagged = admin.get("/api/events?flagged=true").json()["events"]
    assert [e["id"] for e in flagged] == [did]
    # the register changes after the decision: the detail shows R1 as it was
    reg = admin.get("/api/register").json()
    e1 = {**reg["entries"][0], "name": "Renamed later"}
    assert admin.put("/api/register/entries/R1", json=e1, headers=H).status_code == 200
    d = admin.get(f"/api/events/{did}").json()
    assert d["event"]["action"] == "block"
    assert [(e["id"], e["name"], e["sources"]) for e in d["entries"]] == [
        ("R1", "Projekt Falke", ["policy", "decoder"])]
    assert d["event"]["trace"]["policy_steps"][-1]["step"] == "not_allowed_at_safe_destination"
    assert d["evidence"]["stored"] is False and d["evidence"]["enabled_now"] is False
    assert admin.get("/api/events/nope").status_code == 404
    assert admin.post(f"/api/events/{did}/evidence").status_code == 403           # X-SG-Admin required
    assert admin.post(f"/api/events/{did}/evidence", headers=H).status_code == 404  # nothing stored
    assert len(Store(cfg.db_path).evidence_accesses(did)) == 1                     # the attempt is logged
    # enabling evidence needs the key
    p = admin.get("/api/policy").json()["policy"]
    p["evidence"]["enabled"] = True
    r = admin.put("/api/policy", json={"policy": p}, headers=H)
    assert r.status_code == 422 and "SG_EVIDENCE_KEY" in r.json()["detail"]


def test_admin_evidence_roundtrip(cfg, monkeypatch, tmp_path):
    pytest.importorskip("cryptography")
    import base64
    import os
    key = os.urandom(32)
    monkeypatch.setenv("SG_EVIDENCE_KEY", base64.b64encode(key).decode())
    store = Store(cfg.db_path)
    store.set_setting("admin_password", hash_password("correct horse"))
    store.save("register", REGISTER)
    client = httpx.AsyncClient(transport=httpx.MockTransport(fake_vllm.handler))
    gw = Gateway(store, {"4b": Decoder("4b", FREEZE_4B, "decoder_v1", "http://fake/v1/chat/completions", None, 5,
                                       client=client)}, None, b"k", evidence_key=cfg.evidence_key)
    dec = TestClient(create_decide(cfg, gateway=gw))
    adm = TestClient(create_admin(cfg))
    adm.post("/api/login", json={"password": "correct horse"})
    H = {"X-SG-Admin": "1"}
    p = adm.get("/api/policy").json()["policy"]
    p["evidence"] = {"enabled": True, "retention_days": 7, "actions": ["block"]}
    assert adm.put("/api/policy", json={"policy": p}, headers=H).status_code == 200
    h = {"Authorization": "Bearer k123"}
    routed = dec.post("/v1/decide", json=body("rebate [[leak:R3]]"), headers=h).json()
    blocked = dec.post("/v1/decide", json=body("Falke deal [[leak:R1]]"), headers=h).json()
    assert adm.get(f"/api/events/{routed['decision_id']}").json()["evidence"]["stored"] is False  # not in actions
    d = adm.get(f"/api/events/{blocked['decision_id']}").json()
    assert d["evidence"]["stored"] is True and "Falke deal" not in str(d)
    ev = adm.post(f"/api/events/{blocked['decision_id']}/evidence", headers=H).json()
    assert "Falke deal" in ev["evidence"]["parts"][0]["text"]
    assert ev["expires_at"] - ev["created_at"] == pytest.approx(7 * 86400)
    assert adm.get(f"/api/events/{blocked['decision_id']}").json()["evidence"]["views"] == 1


def test_api_keys_and_decision_export(cfg, decide, admin):
    """Keys from the admin UI read the decision log over /api/v1 (a SIEM pulling decisions), and nothing else."""
    h = {"Authorization": "Bearer k123"}
    ids = [decide.post("/v1/decide", json=body(t), headers=h).json()["decision_id"]
           for t in ("hi", "Falke deal [[leak:R1]]", "rebate [[leak:R3]]", "thanks")]
    assert admin.get("/api/v1/decisions").status_code == 401                       # no key
    assert admin.post("/api/keys", json={"name": "siem"}).status_code == 401        # admin login needed
    admin.post("/api/login", json={"password": "correct horse"})
    H = {"X-SG-Admin": "1"}
    assert admin.post("/api/keys", json={"name": "siem"}).status_code == 403        # X-SG-Admin required
    assert admin.post("/api/keys", json={"name": " "}, headers=H).status_code == 422
    r = admin.post("/api/keys", json={"name": "Splunk", "expires_days": 90}, headers=H).json()
    secret, kid = r["secret"], r["key"]["id"]
    assert secret.startswith("sgk_") and r["key"]["prefix"] == secret[:12] and r["key"]["scopes"] == ["decisions:read"]
    listed = admin.get("/api/keys").json()["keys"]
    assert [k["id"] for k in listed] == [kid] and secret not in str(listed) and "key_hash" not in listed[0]
    assert secret not in Store(cfg.db_path).conn().execute("SELECT * FROM api_keys").fetchone()["key_hash"]

    siem = TestClient(admin.app)  # a separate client: no session cookie
    K = {"Authorization": f"Bearer {secret}"}
    assert siem.get("/api/v1/decisions", headers={"Authorization": "Bearer sgk_wrong"}).status_code == 401
    assert siem.get("/api/register", headers=K).status_code == 401                 # a key is not an admin session
    assert siem.get(f"/api/events/{ids[1]}", headers=K).status_code == 401
    assert siem.post(f"/api/events/{ids[1]}/evidence", headers={**K, **H}).status_code == 401
    # paging: oldest first, `after` = the previous page's next_after
    p1 = siem.get("/api/v1/decisions?limit=3", headers=K).json()
    assert [d["id"] for d in p1["decisions"]] == ids[:3] and p1["has_more"] is True
    p2 = siem.get(f"/api/v1/decisions?after={p1['next_after']}&limit=3", headers=K).json()
    assert [d["id"] for d in p2["decisions"]] == ids[3:] and p2["has_more"] is False
    p3 = siem.get(f"/api/v1/decisions?after={p2['next_after']}", headers=K).json()
    assert p3 == {"decisions": [], "next_after": p2["next_after"], "has_more": False}
    d = p1["decisions"][1]
    assert d["action"] == "block" and d["entries"] == ["R1"] and d["time"].endswith("+00:00")
    assert d["trace"]["policy_steps"] and "Falke deal" not in str(p1)            # metadata only, no request text
    flagged = siem.get("/api/v1/decisions?flagged=true", headers=K).json()["decisions"]
    assert [x["id"] for x in flagged] == ids[1:3]
    assert [x["id"] for x in siem.get("/api/v1/decisions?action=route_safe", headers=K).json()["decisions"]] == [ids[2]]
    assert siem.get(f"/api/v1/decisions/{ids[2]}", headers=K).json()["decision"]["action"] == "route_safe"
    assert siem.get("/api/v1/decisions/nope", headers=K).status_code == 404
    assert admin.get("/api/keys").json()["keys"][0]["last_used_at"] is not None
    # revoked and expired keys stop working
    assert admin.delete(f"/api/keys/{kid}", headers=H).json()["key"]["revoked_at"] is not None
    assert admin.delete(f"/api/keys/{kid}", headers=H).status_code == 404
    assert siem.get("/api/v1/decisions", headers=K).status_code == 401
    old = admin.post("/api/keys", json={"name": "old", "expires_days": 1}, headers=H).json()
    Store(cfg.db_path).conn().execute("UPDATE api_keys SET expires_at=1 WHERE id=?", (old["key"]["id"],))
    assert siem.get("/api/v1/decisions", headers={"Authorization": f"Bearer {old['secret']}"}).status_code == 401


def test_admin_patterns(cfg, decide, admin):
    admin.post("/api/login", json={"password": "correct horse"})
    H = {"X-SG-Admin": "1"}
    p = admin.get("/api/policy").json()["policy"]
    assert p["patterns"] == []
    pat = {"name": "customer_number", "pattern": r"\bKD-\d{6}\b", "ignore_case": False, "action": "block", "entry": "R2"}
    r = admin.put("/api/policy", json={"policy": {**p, "patterns": [{**pat, "pattern": r"(a)\1"}]}}, headers=H)
    assert r.status_code == 422 and "RE2" in r.json()["detail"]
    r = admin.put("/api/policy", json={"policy": {**p, "patterns": [{**pat, "entry": "R99"}]}}, headers=H)
    assert r.status_code == 422 and "R99" in r.json()["detail"]
    assert admin.put("/api/policy", json={"policy": {**p, "patterns": [pat]}, "note": "customer numbers"},
                     headers=H).status_code == 200
    t = admin.post("/api/patterns/test", json={"patterns": [pat], "text": "an KD-123456 und AKIAABCDEFGHIJKLMNOP"},
                   headers=H).json()
    assert [m["name"] for m in t["matches"]] == ["customer_number"] and t["credentials"] == ["aws_access_key"]
    assert admin.post("/api/patterns/test", json={"patterns": [{**pat, "pattern": "x*"}], "text": "a"},
                      headers=H).status_code == 422
    d = decide.post("/v1/decide", json=body("Rechnung für KD-123456"), headers={"Authorization": "Bearer k123"}).json()
    assert (d["action"], d["reason"], d["layer"]) == ("block", "pattern", "L1")
    det = admin.get(f"/api/events/{d['decision_id']}").json()
    assert det["event"]["patterns"] == ["customer_number"]
    assert [(e["id"], e["sources"]) for e in det["entries"]] == [("R2", ["policy", "pattern"])]


def test_examples_import(cfg, admin, monkeypatch):
    """examples/register.yaml passes the admin's entry checks; the CLI imports both example files."""
    import subprocess
    import sys
    root = gconfig.ROOT
    assert admin.post("/api/login", json={"password": "correct horse"}).status_code == 200
    r = admin.post("/api/register/import", json={"yaml": (root / "examples" / "register.yaml").read_text()},
                   headers={"X-SG-Admin": "1"})
    assert r.status_code == 200, r.text
    reg = admin.get("/api/register").json()
    assert reg["company_name"] == "Brightwater Components GmbH" and len(reg["entries"]) == 8
    cfg_file = cfg.root / "var" / "test_examples.yaml"
    cfg_file.parent.mkdir(exist_ok=True)
    import yaml
    cfg_file.write_text(yaml.safe_dump(cfg.raw))
    for cmd in (["import-register", "examples/register.yaml"], ["import-agents", "examples/agents.yaml"]):
        out = subprocess.run([sys.executable, "src/gateway/cli.py", "--config", str(cfg_file), *cmd], cwd=root,
                             capture_output=True, text=True)
        assert out.returncode == 0, out.stderr
    cfg_file.unlink()
    _, agents = Store(cfg.db_path).active("agents")
    assert {a["id"]: a["on_flag"] for a in agents["agents"]} == {"A1": "route_safe", "A2": "block"}
