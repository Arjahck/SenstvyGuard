"""The new blocks of an agent call, as the encoder sees them.

An LLM call sends every message so far; the encoder sees only the messages added since the previous call:
- call 0 is split into the system prompt and the rest (the task);
- every later call is one block ("new");
- a block longer than CHUNK_CHARS is cut into pieces at line breaks.

The encoder was trained and evaluated on blocks built by exactly this code (the model repository's parity test
checks every validation block), so don't change it.
"""
from __future__ import annotations

from gateway.prompt import render_agent

CHUNK_CHARS = 6000  # ~1.5-2K mmBERT tokens (encoder max_len 2048)


def chunk_text(text: str, size: int = CHUNK_CHARS) -> list[str]:
    """Pieces of at most `size` characters, cut at line breaks (a longer line is cut where it must)."""
    if len(text) <= size:
        return [text]
    out, cur = [], ""
    for line in text.split("\n"):
        while len(line) > size:
            if cur:
                out.append(cur)
                cur = ""
            out.append(line[:size])
            line = line[size:]
        if cur and len(cur) + 1 + len(line) > size:
            out.append(cur)
            cur = line
        else:
            cur = f"{cur}\n{line}" if cur else line
    if cur:
        out.append(cur)
    return out


def call_parts(new: list[dict], first_call: bool) -> dict[str, str]:
    """{part: rendered text} for the messages a call adds: call 0 -> "system" and "task", later calls -> "new".
    Empty parts are left out."""
    parts = [("new", new)] if not first_call else [("system", [m for m in new if m["role"] == "system"]),
                                                   ("task", [m for m in new if m["role"] != "system"])]
    return {n: render_agent(g) for n, g in parts if g}


def new_blocks(new: list[dict], first_call: bool) -> list[dict]:
    """The encoder inputs of one call: [{"part", "piece", "pieces", "text"}], pieces of long parts in order."""
    out = []
    for n, t in call_parts(new, first_call).items():
        pieces = chunk_text(t)
        out += [{"part": n, "piece": j, "pieces": len(pieces), "text": p} for j, p in enumerate(pieces)]
    return out
