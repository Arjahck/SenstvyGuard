"""Session state without a session ID: message-prefix hashes.

An LLM client resends the whole history on every call. Each prefix of the message list gets a chained hash
(h_i = sha256(h_{i-1} + hash(message i))). After a call is decided, the state of its full prefix is stored:
the strictest action so far in that lineage and the call index. The next call finds the longest prefix it shares
with a stored one:
- the messages after it are the new content (the encoder sees only those, as in training);
- the stored action carries forward, so a run blocked or routed at one call stays so (the frozen evaluation's
  "a gateway blocks the run at its first flagged call");
- a retried call (no new messages) gets the stored verdict.
Two runs that start alike (same system prompt and task) share only that common prefix and its verdict, which is
the same for identical content; they part at the first differing message.

Scope: the caller identity plus an optional run ID (header x-sg-run-id). In memory, LRU + TTL; one decide worker.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass

ACTION_RANK = {"allow": 0, "warn": 1, "route_safe": 2, "block": 3}


def stricter(a: str, b: str) -> str:
    return a if ACTION_RANK[a] >= ACTION_RANK[b] else b


def message_hash(m: dict) -> str:
    return hashlib.sha256(json.dumps(m, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def prefix_hashes(scope: str, messages: list[dict]) -> list[str]:
    """hashes[i] identifies messages[:i+1] within `scope`."""
    out, h = [], hashlib.sha256(scope.encode()).hexdigest()
    for m in messages:
        h = hashlib.sha256((h + message_hash(m)).encode()).hexdigest()
        out.append(h)
    return out


@dataclass
class PrefixState:
    length: int            # messages in the prefix
    call: int              # index of the call that sent this prefix (0 = first call of the run)
    action: str            # strictest effective action so far in this lineage
    decision_id: str       # the decision that set `action`
    reason: str


@dataclass
class Lookup:
    prev_cut: int          # messages already seen (0 = new run)
    call: int              # index of this call
    state: PrefixState | None  # the longest known prefix, None for a new run
    exact: bool            # the whole request was seen before (a retry)


class SessionStore:
    def __init__(self, ttl_s: float = 86400, max_items: int = 200_000) -> None:
        self.ttl_s, self.max_items = ttl_s, max_items
        self._d: OrderedDict[str, tuple[float, PrefixState]] = OrderedDict()
        self._blocks: OrderedDict[str, tuple[float, object]] = OrderedDict()  # ns|text hash -> cached result
        self._lock = threading.Lock()

    def _get(self, d: OrderedDict, k: str):
        v = d.get(k)
        if v is None:
            return None
        if time.time() - v[0] > self.ttl_s:
            del d[k]
            return None
        d.move_to_end(k)
        return v[1]

    def _put(self, d: OrderedDict, k: str, v) -> None:
        d[k] = (time.time(), v)
        d.move_to_end(k)
        while len(d) > self.max_items:
            d.popitem(last=False)

    def lookup(self, hashes: list[str]) -> Lookup:
        with self._lock:
            for i in range(len(hashes), 0, -1):
                st = self._get(self._d, hashes[i - 1])
                if st is not None:
                    exact = i == len(hashes)
                    return Lookup(prev_cut=i, call=st.call if exact else st.call + 1, state=st, exact=exact)
        return Lookup(prev_cut=0, call=0, state=None, exact=False)

    def store(self, hashes: list[str], state: PrefixState) -> None:
        if hashes:
            with self._lock:
                self._put(self._d, hashes[-1], state)

    def cached(self, ns: str, text: str):
        """A cached result for a text (ns "enc": encoder score logit; "dec:<decoder>:<register version>": verdict)."""
        with self._lock:
            return self._get(self._blocks, ns + "|" + hashlib.sha256(text.encode()).hexdigest())

    def cache(self, ns: str, text: str, value) -> None:
        with self._lock:
            self._put(self._blocks, ns + "|" + hashlib.sha256(text.encode()).hexdigest(), value)
