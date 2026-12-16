"""The decision pipeline: normalize -> L1 rules -> L2 encoder -> L3 decoder -> L4 policy -> sticky session.

Chat: the encoder and the decoder see the whole conversation (USER/ASSISTANT turns), as in training and eval. A chat
system prompt is scored as its own SYSTEM block (agent cut-off) and, if forwarded, judged by the decoder on its own;
both results are cached by text.

Agent calls: the encoder sees only the blocks the call adds (gateway.blocks), the decoder sees the whole call; the
call goes to the decoder when any new block reaches the cut-off, as in the frozen evaluation. The session keeps the
strictest action, so a run blocked or routed at one call stays so (gateway.sessions).

Fail-closed: when the decoder can't answer (down, timeout, too long), the policy's fail_closed_action decides.

Every event carries a metadata trace (no request text): per part (conversation / system / agent call) the encoder
score and cut-off, whether it went to the decoder, the decoder's score, threshold, label, type and entries; the rule
hits; the policy steps; the decision a sticky session comes from. With the opt-in evidence setting, flagged decisions
also store their text, encrypted (gateway.evidence).
"""
from __future__ import annotations

import hashlib
import hmac
import time
import logging
import uuid
from dataclasses import dataclass, field

from gateway import policy as pol
from gateway import evidence as evd
from gateway.decoder import Decoder, DecoderError
from gateway.encoder import Encoder
from gateway.normalize import is_agent_traffic, normalize
from gateway.blocks import new_blocks
from gateway.prompt import render_agent, render_conversation
from gateway.rules import AliasMatcher, Pattern, compile_patterns, run_rules
from gateway.schema import DecideRequest, Decision
from gateway.sessions import PrefixState, SessionStore, prefix_hashes, stricter
from gateway.store import Store

log = logging.getLogger("senstvyguard.service")


@dataclass
class Active:
    """The active documents and what is built from them; rebuilt when a version changes."""
    versions: dict = field(default_factory=dict)
    policy: dict = field(default_factory=lambda: pol.with_defaults(None))
    register: dict[str, dict] = field(default_factory=dict)
    entries: list[dict] = field(default_factory=list)
    agents: dict[str, dict] = field(default_factory=dict)
    matcher: AliasMatcher | None = None
    patterns: list[Pattern] = field(default_factory=list)  # the policy's custom patterns, compiled (RE2)


class Gateway:
    def __init__(self, store: Store, decoders: dict[str, Decoder], encoder: Encoder | None, hmac_key: bytes,
                 sessions: SessionStore | None = None, use_rules: bool = True,
                 evidence_key: bytes | None = None) -> None:
        self.store, self.decoders, self.encoder = store, decoders, encoder
        self.hmac_key, self.use_rules, self.evidence_key = hmac_key, use_rules, evidence_key
        self.sessions = sessions or SessionStore()
        self.active = Active()
        self.refresh(force=True)

    # ------------------------------------------------------------------ documents
    def refresh(self, force: bool = False) -> None:
        versions = {k: self.store.active_version(k) for k in ("register", "policy", "agents")}
        if not force and versions == self.active.versions:
            return
        a = Active(versions=versions)
        if (p := self.store.active("policy")):
            a.policy = pol.with_defaults(p[1])
        # checked when the admin saves; a failure here raises, so requests fail closed rather than skip a pattern
        a.patterns = compile_patterns(a.policy.get("patterns") or [])
        if (r := self.store.active("register")):
            a.entries = [e for e in r[1].get("entries") or []]
            a.register = {e["id"]: e for e in a.entries}
            a.matcher = AliasMatcher(self.hmac_key, a.entries)
        if (g := self.store.active("agents")):
            a.agents = {x["id"]: x for x in g[1].get("agents") or []}
        self.active = a

    def caller_hash(self, caller: str) -> str:
        return hmac.new(self.hmac_key, caller.encode(), hashlib.sha256).hexdigest()[:16]

    # ------------------------------------------------------------------ layers
    def encoder_scores(self, texts: list[str]) -> list[float]:
        out, todo = [None] * len(texts), []
        for i, t in enumerate(texts):
            c = self.sessions.cached("enc", t)
            if c is None:
                todo.append(i)
            else:
                out[i] = c
        if todo:
            for i, s in zip(todo, self.encoder.score_logits([texts[i] for i in todo])):
                out[i] = s
                self.sessions.cache("enc", texts[i], s)
        return out

    async def judge(self, dec: Decoder, entries: list[dict], body: str, cache: bool) -> object:
        ns = f"dec:{dec.name}:{self.active.versions.get('register')}"
        if cache and (c := self.sessions.cached(ns, body)) is not None:
            return c
        res = await dec.classify(entries, body)
        if cache:
            self.sessions.cache(ns, body, res)
        return res

    # ------------------------------------------------------------------ decide
    async def decide(self, req: DecideRequest, register_view: list[dict] | None = None) -> Decision:
        """register_view: replay only (src/gateway/cli.py replay), to judge an eval row against its own register
        view; live traffic always uses the active register."""
        t0 = time.perf_counter()
        self.refresh()
        A = self.active
        P = A.policy
        entries = A.entries if register_view is None else register_view
        register = A.register if register_view is None else {e["id"]: e for e in register_view}
        ident = req.identity
        norm = normalize(req.api, req.body)
        agent_id = ident.agent_id()
        traffic = "agents" if is_agent_traffic(norm, agent_id) else "chat"
        ch = P["channels"][traffic]
        msgs = norm.messages
        hashes = prefix_hashes(f"{ident.caller()}|{req.run_id or ''}", msgs)
        lk = self.sessions.lookup(hashes)
        prior = lk.state.action if lk.state else "allow"
        did = uuid.uuid4().hex
        ev = {"id": did, "ts": time.time(), "channel": traffic, "api": req.api, "caller": self.caller_hash(ident.caller()),
              "agent_id": agent_id, "department": ident.department(), "model": req.model, "mode": ch["mode"],
              "call": lk.call, "policy_version": A.versions.get("policy"), "register_version": A.versions.get("register"),
              "agents_version": A.versions.get("agents")}
        trace: dict = {"traffic": traffic, "parts": [], "policy_steps": [], "target_model": None}
        if lk.state:
            trace["session"] = {"prior_action": prior, "prior_decision": lk.state.decision_id,
                                "prior_reason": lk.state.reason}
        texts: dict = {"bodies": [], "rule_texts": [], "blocks": [], "reasons": {}}  # evidence only

        def finish(base: str, action: str, reason: str, layer: str, label=None, severity=None, entries=(),
                   s_dec=None, s_enc=None, decoder=None, lat=None, rules=None, new_count=0, steps=None,
                   detail=None) -> Decision:
            if ch["mode"] == "audit":
                eff = "allow"
            else:
                pr = "warn" if ch["mode"] == "warn" and prior in ("route_safe", "block") else prior
                eff = stricter(action, pr)
                if eff != action:
                    trace["sticky_from"] = lk.state.decision_id
                    trace["own_action"] = action
                    reason, layer = f"sticky({lk.state.reason})", "session"
            self.sessions.store(hashes, PrefixState(length=len(msgs), call=lk.call, action=eff, decision_id=did,
                                                    reason=reason))
            lat = lat or {}
            trace["policy_steps"] = steps or []
            trace["target_model"] = P["safe_destination"] if eff == "route_safe" else None
            if detail:
                trace["fail_closed_detail"] = detail[:300]
            if rules:
                trace["rules"] = {"alias_entries": rules.alias_entries, "credentials": rules.credentials,
                                  "patterns": rules.patterns, "texts": len(texts["rule_texts"])}
            stored = False
            if register_view is None and (eff != "allow" or base != "allow"):
                stored = self.capture(did, P["evidence"], base, eff, texts, trace)
            ev.update(action=eff, base_action=base, layer=layer, reason=reason, label=label, severity=severity,
                      entries=list(entries), s_dec=s_dec, s_enc=s_enc, decoder=decoder, new_blocks=new_count,
                      rule_aliases=(rules.alias_entries if rules else []), credentials=(rules.credentials if rules else []),
                      patterns=[p["name"] for p in rules.patterns] if rules else [],
                      lat_l1=lat.get("l1"), lat_l2=lat.get("l2"), lat_l3=lat.get("l3"),
                      lat_total=(time.perf_counter() - t0) * 1000, trace=trace, evidence=int(stored))
            self.store.add_event(ev)
            return Decision(decision_id=did, action=eff, target_model=P["safe_destination"] if eff == "route_safe" else None,
                            base_action=base, mode=ch["mode"], reason=reason, layer=layer, traffic=traffic, label=label,
                            severity=severity, entries=list(entries), call=lk.call,
                            fail_closed_action=pol.fail_closed_action(P, traffic),
                            side_effect_tools=(A.agents.get(agent_id) or {}).get("side_effect_tools", []) if agent_id else [],
                            message=P["block_message"] if eff in ("block", "warn") else None,
                            policy_version=A.versions.get("policy"), register_version=A.versions.get("register"))

        if lk.exact and lk.state:  # a retry of a call already decided: same content, same verdict
            trace["retry_of"] = lk.state.decision_id
            return finish(lk.state.action, lk.state.action, f"retry({lk.state.reason})", "session",
                          steps=[{"step": "retry", "decision": lk.state.decision_id, "action": lk.state.action}])

        # what each layer sees
        sys_msgs = [m for m in msgs if m["role"] == "system"]
        if traffic == "agents":
            blocks = new_blocks(msgs[lk.prev_cut:], first_call=lk.call == 0)
            enc_items = [(b["text"], "agents") for b in blocks]
            rule_texts = [b["text"] for b in blocks]
            bodies = [("call", render_agent(msgs), False)]
        else:
            conv = [m for m in msgs if m["role"] in ("user", "assistant")]
            body = render_conversation(conv) if conv else ""
            sys_body = render_agent(sys_msgs) if sys_msgs else ""
            enc_items = ([(body, "chat")] if body else []) + ([(sys_body, "agents")] if sys_body else [])
            rule_texts = [m["text"] for m in conv if m["role"] == "user"] + [m["text"] for m in sys_msgs]
            bodies = ([("conversation", body, False)] if body else []) + ([("system", sys_body, True)] if sys_body else [])
        lat: dict[str, float] = {}
        parts = [{"part": part, "call": lk.call if traffic == "agents" else None, "forwarded": True} for part, _, _ in bodies]
        trace["parts"] = parts
        texts.update(bodies=[b for _, b, _ in bodies], rule_texts=rule_texts,
                     blocks=[x for x, _ in enc_items] if traffic == "agents" else [])

        # L1
        t = time.perf_counter()
        rules = run_rules(rule_texts, A.matcher, A.patterns) if self.use_rules else None
        lat["l1"] = (time.perf_counter() - t) * 1000
        alias_hit = bool(rules and rules.force_decoder)
        pattern_block = bool(rules and rules.pattern_floor == "block")  # the models can't change a block: skip them

        # L2: which bodies go to the decoder
        s_enc = None
        send = [True] * len(bodies)
        if pattern_block:
            send = [False] * len(bodies)
            for pt in parts:
                pt["forwarded"] = False
            trace["encoder_skipped"] = "pattern_block"
        elif ch["encoder"] and not alias_hit and self.encoder is not None and enc_items:
            t = time.perf_counter()
            scores = self.encoder_scores([x for x, _ in enc_items])
            lat["l2"] = (time.perf_counter() - t) * 1000
            fwd = [self.encoder.forwards(s, tr) for s, (_, tr) in zip(scores, enc_items)]
            s_enc = max(scores)
            if traffic == "agents":
                send = [any(fwd)]
                parts[0].update(encoder={"score": max(scores), "cutoff": self.encoder.cutoffs["agents"],
                                         "blocks": len(scores), "blocks_forwarded": sum(fwd)})
            else:
                send = fwd  # [conversation, system] in the same order as bodies
                for pt, sc, (_, tr) in zip(parts, scores, enc_items):
                    pt["encoder"] = {"score": sc, "cutoff": self.encoder.cutoffs[tr]}
            for pt, go in zip(parts, send):
                pt["forwarded"] = bool(go)
        else:
            trace["encoder_skipped"] = (("alias_hit" if rules.alias_entries else "pattern_hit") if alias_hit
                                        else "off" if not ch["encoder"]
                                        else "not_loaded" if self.encoder is None else "nothing_to_score")
        # (encoder off, missing, or an alias hit: everything goes to the decoder)

        # L3
        dec_name = ch["model"]
        dec = self.decoders.get(dec_name)
        flagged, label, severity_lbl, dec_entries, s_dec = False, None, None, [], None
        if any(send):
            if dec is None:
                fc = pol.fail_closed_action(P, traffic)
                return finish(fc, fc, "decoder_not_configured", "fail_closed", rules=rules, lat=lat,
                              steps=[{"step": "fail_closed", "setting": "fail_closed_action", "action": fc}])
            t = time.perf_counter()
            try:
                for (part, body_text, cacheable), go, pt in zip(bodies, send, parts):
                    if not go:
                        continue
                    r = await self.judge(dec, entries, body_text, cache=cacheable and register_view is None)
                    pt["decoder"] = {"name": dec.name, "s": r.s, "threshold": dec.threshold, "flagged": r.flagged,
                                     "label": r.label, "severity": r.severity, "type": r.type, "entries": r.entries,
                                     "format": r.format}
                    texts["reasons"][part] = r.reason
                    s_dec = r.s if s_dec is None else max(s_dec, r.s)
                    if r.flagged:
                        flagged = True
                        label = label or r.label
                        severity_lbl = severity_lbl or r.severity
                        dec_entries += [e for e in r.entries if e not in dec_entries]
            except DecoderError as e:
                lat["l3"] = (time.perf_counter() - t) * 1000
                fc = pol.fail_closed_action(P, traffic)
                return finish(fc, fc, e.reason, "fail_closed", rules=rules, lat=lat, s_enc=s_enc, decoder=dec_name,
                              steps=[{"step": "fail_closed", "setting": "fail_closed_action", "action": fc}],
                              detail=e.detail)
            lat["l3"] = (time.perf_counter() - t) * 1000

        # L4
        res = pol.decide(P, pol.PolicyInput(
            traffic=traffic, model=req.model, flagged=flagged, decoder_entries=dec_entries, register=register,
            credentials=rules.credentials if rules else [], groups=ident.groups(),
            agent=A.agents.get(agent_id) if agent_id else None, is_agent=traffic == "agents",
            patterns=rules.patterns if rules else []))
        if res.reason in ("credential", "pattern"):
            layer = "L1"
        elif not any(send):
            layer = "L2"
        else:
            layer = "L3" if res.base == "allow" else "L4"
        return finish(res.base, res.action, res.reason, layer, label=label if flagged else None,
                      severity=res.severity or severity_lbl, entries=res.entries or dec_entries, s_dec=s_dec,
                      s_enc=s_enc, decoder=dec_name if any(send) else None, lat=lat, rules=rules,
                      new_count=len(enc_items), steps=res.steps)

    # ------------------------------------------------------------------ evidence (opt-in)
    def capture(self, did: str, setting: dict, base: str, eff: str, texts: dict, trace: dict) -> bool:
        """Store the encrypted request text of a flagged decision when the policy asks for it. Never raises: a
        failure is noted in the trace and the decision stands."""
        if not setting.get("enabled"):
            return False
        acts = set(setting.get("actions") or [])
        if eff not in acts and base not in acts:
            return False
        if not texts["bodies"] and not texts["rule_texts"]:
            trace["evidence"] = "nothing_to_store"  # a retry: the decision it repeats holds the evidence
            return False
        if self.evidence_key is None:
            trace["evidence"] = "no_key"
            return False
        try:
            parts = [{"part": pt["part"], "call": pt.get("call"), "text": body, "reason": texts["reasons"].get(pt["part"])}
                     for pt, body in zip(trace["parts"], texts["bodies"])]
            payload = evd.build_payload(parts, texts["rule_texts"], texts["blocks"])
            nonce, ct = evd.encrypt(self.evidence_key, did, payload)
            self.store.add_evidence(did, nonce, ct, float(setting.get("retention_days") or 30))
        except Exception as e:  # noqa: BLE001 - evidence must never break a decision
            log.exception("evidence capture failed")
            trace["evidence"] = f"error: {type(e).__name__}"
            return False
        trace["evidence"] = "stored"
        return True
