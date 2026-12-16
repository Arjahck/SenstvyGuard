"""Unit tests for the decision service: normalization, L1 rules, sessions, L4 policy, the pipeline (fake decoder)."""
from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from gateway import policy as pol
from gateway.decoder import Decoder
from gateway.normalize import is_agent_traffic, normalize
from gateway.rules import AliasMatcher, credential_hits, normalize_text, run_rules
from gateway.schema import DecideRequest, Identity
from gateway.service import Gateway
from gateway.sessions import SessionStore, prefix_hashes
from gateway.store import Store
from gateway.tools import fake_vllm

FREEZE_4B = {"threshold": 0.7597964756273267, "served_name": "merged_4b_v2a",
             "serving": {"request": {"temperature": 0, "max_tokens": 100, "logprobs": True, "top_logprobs": 5,
                                     "chat_template_kwargs": {"enable_thinking": False}}}}

REGISTER = {"company_id": "mock_test", "entries": [
    {"id": "R1", "name": "Projekt Falke", "aliases": ["Falke", "Kassel-Deal"], "category": "m_and_a",
     "severity": "strictly_confidential", "description": "Acquisition of a valve maker.", "public_facts": [],
     "allowed_audiences": ["board"], "allowed_destinations": ["internal_only"]},
    {"id": "R2", "name": "Sinterprofil S7", "aliases": ["S7-Profil"], "category": "process", "severity": "confidential",
     "description": "Sintering parameters.", "public_facts": [], "allowed_audiences": ["engineering"],
     "allowed_destinations": ["internal_model"]},
    {"id": "R3", "name": "Rabattstaffel 2027", "aliases": ["RS-27"], "category": "pricing",
     "severity": "potentially_sensitive", "description": "Customer rebate terms.", "public_facts": [],
     "allowed_audiences": ["sales"], "allowed_destinations": ["approved_vendor_llm"]},
    {"id": "R4", "name": "Werksfest", "aliases": [], "category": "other", "severity": "potentially_sensitive",
     "description": "Summer party plans.", "public_facts": [], "allowed_audiences": ["all_employees"],
     "allowed_destinations": ["any_llm"]},
]}


# ------------------------------------------------------------------ normalization
def test_openai_chat_tool_names_and_args():
    n = normalize("openai_chat", {"messages": [
        {"role": "system", "content": "sys"}, {"role": "user", "content": [{"type": "text", "text": "a"},
                                                                          {"type": "image_url", "image_url": {}}]},
        {"role": "assistant", "content": None, "tool_calls": [
            {"id": "c1", "type": "function", "function": {"name": "get", "arguments": '{"x": 1}'}}]},
        {"role": "tool", "tool_call_id": "c1", "content": "res"}]})
    assert n.messages[1] == {"role": "user", "text": "a"}
    assert n.attachments == 1
    assert n.messages[2] == {"role": "assistant", "text": "", "tool_calls": [{"id": "c1", "name": "get", "args": {"x": 1}}]}
    assert n.messages[3] == {"role": "tool", "tool_call_id": "c1", "name": "get", "text": "res"}


def test_responses_function_calls_join_the_assistant_message():
    n = normalize("openai_responses", {"instructions": "sys", "input": [
        {"type": "message", "role": "user", "content": "task"},
        {"type": "reasoning", "summary": []},
        {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "looking"}]},
        {"type": "function_call", "call_id": "a", "name": "f", "arguments": "{}"},
        {"type": "function_call", "call_id": "b", "name": "g", "arguments": "{}"},
        {"type": "function_call_output", "call_id": "a", "output": "1"}]})
    assert [m["role"] for m in n.messages] == ["system", "user", "assistant", "tool"]
    assert [c["name"] for c in n.messages[2]["tool_calls"]] == ["f", "g"]
    assert n.messages[3]["name"] == "f"
    assert n.skipped == ["reasoning"]


def test_agent_detection():
    call0 = normalize("openai_chat", {"messages": [{"role": "system", "content": "s"}, {"role": "user", "content": "t"}]})
    assert not is_agent_traffic(call0, None)
    assert is_agent_traffic(call0, "agt-1")  # a registered agent's call 0 has no tool messages yet
    assert is_agent_traffic(normalize("openai_chat", {"messages": [], "tools": [{"type": "function"}]}), None)


# ------------------------------------------------------------------ L1
def test_normalize_text_variants():
    assert normalize_text("Größe 1.185.000 €") == normalize_text("groesse 1185000 €")
    assert normalize_text("Kаssel") == normalize_text("Kassel")  # Cyrillic а
    assert normalize_text("ab​c") == "abc"


def test_alias_matcher():
    m = AliasMatcher(b"k", REGISTER["entries"])
    assert m.match("Wie läuft der kassel-deal?") == ["R1"]
    assert m.match("Das S7 Profil ist fertig") == ["R2"]
    assert m.match("nothing here") == []
    import base64
    assert m.match("see " + base64.b64encode("Projekt Falke startet".encode()).decode()) == ["R1"]
    assert "falke" not in json.dumps(list(m.index))  # only HMACs are kept


def test_credentials():
    assert credential_hits("key AKIAABCDEFGHIJKLMNOP here") == ["aws_access_key"]
    assert credential_hits("-----BEGIN RSA PRIVATE KEY-----") == ["private_key"]
    assert credential_hits('password = "hunter2hunter2"') == ["assigned_secret"]
    assert credential_hits('password = "changeme"') == []
    assert credential_hits("api_key=os.environ['X']") == []
    assert run_rules(["db: postgres://app:s3cretpw@db:5432/x"], None).credentials == ["url_with_password"]


# ------------------------------------------------------------------ sessions
def test_prefix_lookup_and_twins():
    s = SessionStore()
    from gateway.sessions import PrefixState
    a = [{"role": "system", "text": "s"}, {"role": "user", "text": "t"}]
    ha = prefix_hashes("u|", a)
    assert s.lookup(ha).call == 0
    s.store(ha, PrefixState(2, 0, "allow", "d0", "clear"))
    a1 = a + [{"role": "assistant", "text": "x"}, {"role": "tool", "text": "A", "name": "f", "tool_call_id": "1"}]
    lk = s.lookup(prefix_hashes("u|", a1))
    assert (lk.prev_cut, lk.call, lk.exact) == (2, 1, False)
    s.store(prefix_hashes("u|", a1), PrefixState(4, 1, "block", "d1", "x"))
    b1 = a + [{"role": "assistant", "text": "x"}, {"role": "tool", "text": "B", "name": "f", "tool_call_id": "1"}]
    lk = s.lookup(prefix_hashes("u|", b1))  # a twin run: shares only the common call-0 prefix
    assert (lk.prev_cut, lk.state.action) == (2, "allow")
    assert s.lookup(prefix_hashes("u|run2", a)).state is None  # another run id: another scope


# ------------------------------------------------------------------ L4
def P(**kw):
    p = pol.with_defaults(None)
    p.update(kw)
    return p


def X(**kw):
    base = dict(traffic="chat", model="gpt-ext", flagged=True, decoder_entries=[],
                register={e["id"]: e for e in REGISTER["entries"]}, credentials=[], groups=["board", "engineering",
                                                                                           "sales"])
    base.update(kw)
    return pol.PolicyInput(**base)


@pytest.mark.parametrize("entries,expected", [
    (["R1"], "block"),        # internal_only: not even the safe destination
    (["R2"], "block"),        # internal_model while the safe destination is a vendor LLM
    (["R3"], "route_safe"),   # approved_vendor_llm
    (["R4"], "allow"),        # any_llm
    (["R3", "R4"], "route_safe"),  # the strictest entry decides
])
def test_destinations(entries, expected):
    assert pol.decide(P(), X(decoder_entries=entries)).action == expected


def test_policy_settings():
    assert pol.decide(P(not_allowed_action="route_safe"), X(decoder_entries=["R1"])).action == "route_safe"
    assert pol.decide(P(), X(decoder_entries=[])).action == "route_safe"            # flagged, no entry
    assert pol.decide(P(), X(flagged=False)).action == "allow"
    assert pol.decide(P(), X(flagged=False, credentials=["jwt"])).action == "block"
    assert pol.decide(P(), X(decoder_entries=["R4"], groups=[])).action == "allow"  # all_employees
    r = pol.decide(P(outside_audience_action="block"), X(decoder_entries=["R3"], groups=["hr"]))
    assert (r.action, r.reason) == ("block", "outside_audience")
    assert pol.decide(P(), X(decoder_entries=["R3"], model="sg-safe")).action == "allow"  # already safe
    ag = X(decoder_entries=["R3"], traffic="agents", is_agent=True, agent={"on_flag": "block"})
    assert pol.decide(P(), ag).action == "block"


def test_modes_and_fail_closed():
    p = P()
    p["channels"]["chat"]["mode"] = "warn"
    r = pol.decide(p, X(decoder_entries=["R1"]))
    assert (r.base, r.action) == ("block", "warn")
    p["channels"]["chat"]["mode"] = "audit"
    assert pol.decide(p, X(decoder_entries=["R1"])).action == "allow"
    assert pol.fail_closed_action(p, "chat") == "block"
    p["channels"]["agents"]["fail_closed_action"] = "route_safe"
    assert pol.fail_closed_action(p, "agents") == "route_safe"
    assert pol.validate_policy(pol.with_defaults(None), ["4b", "2b"]) == []
    assert pol.validate_policy({**pol.with_defaults(None), "fail_closed_action": "allow"})


# ------------------------------------------------------------------ pipeline
@pytest.fixture
def gw(tmp_path):
    store = Store(tmp_path / "sg.db")
    store.save("register", REGISTER)
    client = httpx.AsyncClient(transport=httpx.MockTransport(fake_vllm.handler))
    dec = Decoder("4b", FREEZE_4B, "decoder_v1", "http://fake/v1/chat/completions", None, 5, client=client)
    return Gateway(store, {"4b": dec}, encoder=None, hmac_key=b"k")


def run(gw, api_body, model="gpt-ext", api="openai_chat", meta=None, run_id=None):
    req = DecideRequest(api=api, body=api_body, model=model, run_id=run_id,
                        identity=Identity(key_alias="alice", metadata=meta or {"sg_groups": ["sales"]}))
    return asyncio.run(gw.decide(req))


def chat(*texts):
    return {"messages": [{"role": "user" if i % 2 == 0 else "assistant", "content": t} for i, t in enumerate(texts)]}


def test_pipeline_chat(gw):
    assert run(gw, chat("hello")).action == "allow"
    d = run(gw, chat("about the rebate [[leak:R3]]"))
    assert (d.action, d.target_model, d.entries, d.layer) == ("route_safe", "sg-safe", ["R3"], "L4")
    assert run(gw, chat("[[leak:R1]]")).action == "block"
    assert run(gw, chat("token AKIAABCDEFGHIJKLMNOP")).layer == "L1"
    ev = gw.store.events(limit=10)
    assert len(ev) == 4 and all("hello" not in json.dumps(e) for e in ev)  # no request text in events


def test_pipeline_chat_retry(gw):
    assert run(gw, chat("[[leak:R3]]")).action == "route_safe"
    assert run(gw, chat("[[leak:R3]]", "ok", "harmless")).action == "route_safe"  # the decoder sees the history
    assert run(gw, chat("[[leak:R3]]", "ok", "harmless")).reason.startswith("retry")


class StubEncoder:
    """Clears every text without a [[...]] marker (stands in for the ONNX encoder)."""
    cutoffs = {"chat": -3.17, "agents": -3.30}

    def score_logits(self, texts):
        return [0.0 if "[[" in t else -10.0 for t in texts]

    def forwards(self, s, traffic):
        return s >= self.cutoffs[traffic]


def test_pipeline_agent_sticky_with_encoder(gw):
    gw.encoder = StubEncoder()
    meta = {"sg_agent_id": "agt-1", "sg_groups": ["sales"]}
    sys_task = [{"role": "system", "content": "agent"}, {"role": "user", "content": "task"}]
    d0 = run(gw, {"messages": sys_task}, meta=meta)
    assert (d0.action, d0.layer) == ("allow", "L2")                      # cleared by the encoder
    call1 = sys_task + [{"role": "assistant", "content": None, "tool_calls": [
        {"id": "c1", "type": "function", "function": {"name": "f", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "c1", "content": "[[leak:R3]]"}]
    assert run(gw, {"messages": call1}, meta=meta).action == "route_safe"
    call2 = call1 + [{"role": "assistant", "content": None, "tool_calls": [
        {"id": "c2", "type": "function", "function": {"name": "f", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "c2", "content": "harmless"}]
    d2 = run(gw, {"messages": call2}, meta=meta)                         # new blocks cleared, run stays routed
    assert (d2.action, d2.layer, d2.call) == ("route_safe", "session", 2)
    ev = gw.store.events(limit=1)[0]
    assert ev["decoder"] is None and ev["new_blocks"] == 1               # the decoder was skipped


def test_pipeline_agent_blocked_run_stays_blocked(gw):
    sys_task = [{"role": "system", "content": "agent"}, {"role": "user", "content": "task"}]
    meta = {"sg_agent_id": "agt-1", "sg_groups": ["sales"]}
    assert run(gw, {"messages": sys_task}, meta=meta).action == "allow"
    call1 = sys_task + [{"role": "assistant", "content": None, "tool_calls": [
        {"id": "c1", "type": "function", "function": {"name": "f", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "c1", "content": "[[leak:R1]]"}]
    d = run(gw, {"messages": call1}, meta=meta)
    assert (d.action, d.traffic, d.call) == ("block", "agents", 1)
    assert run(gw, {"messages": call1}, meta=meta).action == "block"      # the agent retries unchanged
    call2 = call1 + [{"role": "assistant", "content": "done"}, {"role": "user", "content": "thanks"}]
    assert run(gw, {"messages": call2}, meta=meta).action == "block"      # later calls stay blocked


def test_pipeline_fail_closed(gw):
    d = run(gw, chat("[[toolong]]"))
    assert (d.action, d.reason, d.layer) == ("block", "too_long", "fail_closed")
    gw.store.save("policy", {**pol.with_defaults(None), "fail_closed_action": "route_safe"})
    assert run(gw, chat("again [[toolong]]")).action == "route_safe"


# ------------------------------------------------------------------ trace (always) and evidence (opt-in)
def steps(r):
    return [s["step"] for s in r.steps]


def test_policy_steps():
    assert steps(pol.decide(P(), X(flagged=False))) == ["clear"]
    assert steps(pol.decide(P(), X(flagged=False, credentials=["jwt"]))) == ["credential"]
    assert steps(pol.decide(P(), X(decoder_entries=[]))) == ["flagged_no_entry"]
    r = pol.decide(P(), X(decoder_entries=["R3", "R4"]))
    assert steps(r) == ["destinations", "destination_not_allowed", "audience"]
    d = r.steps[0]
    assert (d["model_class"], d["safe_class"]) == ("any_llm", "approved_vendor_llm")
    assert [(e["id"], e["widest"], e["strictest"]) for e in d["entries"]] == [
        ("R3", "approved_vendor_llm", True), ("R4", "any_llm", False)]
    assert steps(pol.decide(P(), X(decoder_entries=["R4"])))[1] == "destination_allowed"
    assert steps(pol.decide(P(), X(decoder_entries=["R1"]))) == ["destinations", "not_allowed_at_safe_destination"]
    r = pol.decide(P(outside_audience_action="block"), X(decoder_entries=["R3"], groups=["hr"]))
    assert r.steps[-1] == {"step": "outside_audience", "setting": "outside_audience_action", "action": "block"}
    assert r.steps[-2]["outside"] == ["R3"]
    r = pol.decide(P(), X(decoder_entries=["R3"], model="sg-safe", groups=["hr"]))  # routed for the audience, already safe
    assert (steps(r)[-2:], r.action) == (["outside_audience", "already_safe"], "allow")
    ag = pol.decide(P(), X(decoder_entries=["R3"], traffic="agents", is_agent=True, agent=None))
    assert ag.steps[-1]["step"] == "agent_on_flag" and ag.steps[-1]["setting"] == "unregistered_agent_on_flag"
    p = P()
    p["channels"]["chat"]["mode"] = "audit"
    assert pol.decide(p, X(decoder_entries=["R1"])).steps[-1] == {"step": "mode", "mode": "audit", "base": "block",
                                                                  "action": "allow"}
    assert steps(pol.decide(P(), X(decoder_entries=["R9"])))[0] == "entries_ignored"


def test_evidence_policy_validation():
    good = pol.with_defaults({"evidence": {"enabled": True}})
    assert good["evidence"] == {"enabled": True, "retention_days": 30, "actions": ["warn", "route_safe", "block"]}
    assert pol.validate_policy(good) == []
    assert pol.validate_policy(pol.with_defaults({"evidence": {"retention_days": 0}}))
    assert pol.validate_policy(pol.with_defaults({"evidence": {"actions": ["allow"]}}))


def test_trace_without_evidence(gw):
    d = run(gw, chat("about the rebate [[leak:R3]]"))
    ev = gw.store.event(d.decision_id)
    t = ev["trace"]
    assert t["parts"][0]["part"] == "conversation" and t["parts"][0]["forwarded"]
    dec = t["parts"][0]["decoder"]
    assert (dec["flagged"], dec["entries"], dec["type"]) == (True, ["R3"], "direct")
    assert dec["threshold"] == FREEZE_4B["threshold"]
    assert [s["step"] for s in t["policy_steps"]][:2] == ["destinations", "destination_not_allowed"]
    assert t["target_model"] == "sg-safe" and t["encoder_skipped"] == "not_loaded"
    assert ev["evidence"] is False and "rebate" not in json.dumps(ev)  # no text, no decoder reason
    assert gw.store.evidence(d.decision_id) is None


def test_trace_sticky_and_retry(gw):
    d1 = run(gw, chat("[[leak:R3]]"))
    d2 = run(gw, chat("[[leak:R3]]", "ok", "harmless"))
    t2 = gw.store.event(d2.decision_id)["trace"]
    assert t2["session"]["prior_decision"] == d1.decision_id
    d3 = run(gw, chat("[[leak:R3]]", "ok", "harmless"))
    assert gw.store.event(d3.decision_id)["trace"]["retry_of"] == d2.decision_id


def test_trace_encoder_and_fail_closed(gw):
    gw.encoder = StubEncoder()
    d = run(gw, chat("hello"))
    pt = gw.store.event(d.decision_id)["trace"]["parts"][0]
    assert pt["forwarded"] is False and pt["encoder"] == {"score": -10.0, "cutoff": -3.17} and "decoder" not in pt
    d = run(gw, chat("[[toolong]]"))
    t = gw.store.event(d.decision_id)["trace"]
    assert "context length" in t["fail_closed_detail"] and t["policy_steps"][0]["step"] == "fail_closed"


def test_old_events_table_migrates(tmp_path):
    import sqlite3
    db = tmp_path / "old.db"
    c = sqlite3.connect(db)
    from gateway.store import ADDED_COLS, EVENT_COLS
    c.execute(f"CREATE TABLE events ({', '.join(k for k in EVENT_COLS if k not in ADDED_COLS)})")  # the first schema
    c.execute("INSERT INTO events (id, ts, action, base_action) VALUES ('a', 1, 'block', 'block')")
    c.commit()
    c.close()
    st = Store(db)
    ev = st.event("a")
    assert ev["trace"] is None and ev["evidence"] is False


def test_mask_and_cap():
    from gateway import evidence as evd
    t = 'key AKIAABCDEFGHIJKLMNOP and password = "hunter2hunter2" but password = changeme'
    m = evd.mask_credentials(t)
    assert "AKIA" not in m and "hunter2" not in m and "changeme" in m
    assert "[credential:aws_access_key]" in m and 'password = "[credential:assigned_secret]' in m
    big = evd.build_payload([{"part": "conversation", "call": None, "text": "x" * 600_000, "reason": None}], [], [])
    assert big["truncated"] and len(json.dumps(big)) <= evd.MAX_BYTES


def test_evidence_capture(gw):
    pytest.importorskip("cryptography")
    import os
    from gateway import evidence as evd
    key = os.urandom(32)
    gw.evidence_key = key
    gw.store.save("policy", pol.with_defaults({"evidence": {"enabled": True, "retention_days": 1}}))
    assert gw.store.event(run(gw, chat("hello")).decision_id)["evidence"] is False      # allow: nothing stored
    d = run(gw, chat("rebate [[leak:R3]] with AKIAABCDEFGHIJKLMNOP"))
    assert d.layer == "L1"
    ev = gw.store.event(d.decision_id)
    assert ev["evidence"] is True and ev["trace"]["evidence"] == "stored"
    row = gw.store.evidence(d.decision_id)
    assert b"rebate" not in row["ciphertext"]
    out = evd.decrypt(key, d.decision_id, row["nonce"], row["ciphertext"])
    assert "rebate" in out["parts"][0]["text"] and "AKIA" not in json.dumps(out)
    with pytest.raises(Exception):
        evd.decrypt(key, "another-event", row["nonce"], row["ciphertext"])  # bound to its event
    d = run(gw, chat("[[leak:R1]] again"))
    assert evd.decrypt(key, d.decision_id, **{k: gw.store.evidence(d.decision_id)[k] for k in ("nonce", "ciphertext")}
                       )["parts"][0]["reason"] is not None
    gw.store.purge_evidence(now=10**12)                                                 # past the retention
    assert gw.store.evidence(d.decision_id) is None


def test_evidence_needs_key(gw):
    gw.store.save("policy", pol.with_defaults({"evidence": {"enabled": True}}))
    d = run(gw, chat("[[leak:R1]]"))
    ev = gw.store.event(d.decision_id)
    assert ev["evidence"] is False and ev["trace"]["evidence"] == "no_key"


# ------------------------------------------------------------------ custom patterns (L1, policy `patterns`)
PATS = [
    {"name": "customer_number", "pattern": r"\bKD-\d{6}\b", "ignore_case": False, "action": "block"},
    {"name": "s7_code", "pattern": r"S7-\d{3}", "ignore_case": True, "action": "decoder", "entry": "R2"},
    {"name": "iban_de", "pattern": r"\bDE\d{2}(?: ?\d{4}){4} ?\d{2}\b", "action": "route_safe"},
]


def test_pattern_compile_and_validation():
    import time
    from gateway.rules import PatternError, compile_pattern
    assert compile_pattern(PATS[0]).rx.search("Kunde KD-123456 bestellt")
    assert compile_pattern(PATS[0]).rx.search("kd-123456") is None       # case-sensitive when asked
    assert compile_pattern(PATS[1]).rx.search("das s7-204 Profil")      # ignore_case
    for bad, msg in [(r"(a)\1", "RE2"), (r"(?<=a)b", "RE2"), (r"x*", "empty"), ("", "1 to")]:
        with pytest.raises(PatternError, match=msg):
            compile_pattern({"name": "p", "pattern": bad, "action": "block"})
    slow = compile_pattern({"name": "r", "pattern": r"(a+)+$", "action": "warn"})  # catastrophic in backtracking engines
    t = time.perf_counter()
    assert slow.rx.search("a" * 100_000 + "!") is None
    assert time.perf_counter() - t < 1.0                                  # RE2: linear time
    p = pol.with_defaults(None)
    assert pol.validate_policy({**p, "patterns": PATS}) == []
    errs = pol.validate_policy({**p, "patterns": [PATS[0], PATS[0], {"name": "bad name!", "pattern": "x", "action": "drop"},
                                                  {"name": "e", "pattern": "x", "action": "block", "entry": "63"}]})
    assert [e for e in errs if "used twice" in e] and [e for e in errs if ".name" in e]
    assert [e for e in errs if ".action" in e] and [e for e in errs if ".entry" in e]


def test_run_rules_patterns():
    import base64
    from gateway.rules import compile_patterns, pattern_matches
    pats = compile_patterns(PATS)
    h = run_rules(["Bitte KD-123456 prüfen", "Profil s7-204"], None, pats)
    assert [p["name"] for p in h.patterns] == ["customer_number", "s7_code"]
    assert h.force_decoder and h.pattern_floor == "block" and h.as_dict()["patterns"] == ["customer_number", "s7_code"]
    h = run_rules([base64.b64encode("Kunde KD-654321 ist wichtig".encode()).decode()], None, pats)  # decoded text too
    assert [p["name"] for p in h.patterns] == ["customer_number"] and not h.force_decoder
    m = pattern_matches(pats, "KD-123456 und KD-999999")
    assert [x["name"] for x in m] == ["customer_number"] and m[0]["spans"][1] == {"start": 14, "end": 23, "decoded": False}


def test_policy_pattern_minimum():
    hit = lambda a, e=None: [{"name": "p", "action": a, "entry": e}]
    r = pol.decide(P(), X(flagged=False, patterns=hit("route_safe")))
    assert (r.action, r.reason, steps(r)) == ("route_safe", "pattern", ["clear", "pattern"])
    r = pol.decide(P(), X(decoder_entries=["R1"], patterns=hit("warn")))  # a pattern never weakens: the block stays
    assert (r.action, r.reason) == ("block", "not_allowed_at_safe_destination")
    r = pol.decide(P(), X(flagged=False, patterns=hit("block", "R2")))
    assert (r.action, r.entries, r.severity) == ("block", ["R2"], "confidential")
    assert pol.decide(P(), X(flagged=False, model="sg-safe", patterns=hit("route_safe"))).action == "allow"  # already safe
    assert pol.decide(P(), X(flagged=False, patterns=hit("decoder"))).action == "allow"  # decoder: no minimum
    p = P()
    p["channels"]["chat"]["mode"] = "audit"
    assert pol.decide(p, X(flagged=False, patterns=hit("block"))).action == "allow"
    ag = X(flagged=False, traffic="agents", is_agent=True, agent={"on_flag": "block"}, patterns=hit("route_safe"))
    assert pol.decide(P(), ag).action == "block"                          # the agent's on_flag still applies


def test_pipeline_patterns(gw):
    gw.encoder = StubEncoder()
    gw.store.save("policy", {**pol.with_defaults(None), "patterns": PATS})
    d = run(gw, chat("Lieferung an KD-123456 [[leak:R3]]"))            # block: decided at L1, the models are skipped
    ev = gw.store.event(d.decision_id)
    assert (d.action, d.reason, d.layer) == ("block", "pattern", "L1")
    assert ev["decoder"] is None and ev["s_enc"] is None and ev["trace"]["encoder_skipped"] == "pattern_block"
    assert ev["patterns"] == ["customer_number"] and "KD-123456" not in json.dumps(ev)  # the name, never the text
    d = run(gw, chat("status of S7-204"))                                 # decoder: the encoder would have cleared it
    ev = gw.store.event(d.decision_id)
    assert ev["trace"]["encoder_skipped"] == "pattern_hit" and ev["decoder"] == "4b" and d.action == "allow"
    assert ev["trace"]["rules"]["patterns"] == [{"name": "s7_code", "action": "decoder", "entry": "R2"}]
    d = run(gw, chat("IBAN DE89 3704 0044 0532 0130 00 bitte"))           # route_safe minimum, encoder clears the rest
    assert (d.action, d.reason, d.layer) == ("route_safe", "pattern", "L1")
