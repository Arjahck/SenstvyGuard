"""L2 encoder gate: the frozen v1 encoder (3 distilled mmBERT seeds) as FP32 ONNX on CPU.

Score, as frozen (configs/freeze_v1.json `encoder`):
  gate_logit = logsumexp(logits[1:]) - logits[0]       per member (labels allow, ps, conf, strict)
  z          = mean of the members' gate logits
  score_logit = a * z + b                               Platt calibration from the freeze, not the per-seed files
  forward     = score_logit >= cut-off of the traffic type (chat / agents)

The ONNX files are `encoder/onnx/` of the Hugging Face model repository; their hashes are checked at load.
Inputs are truncated at max_len (2048) tokens, as in the frozen evaluation.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import numpy as np


def gate_logit(logits: np.ndarray) -> np.ndarray:
    rest = logits[:, 1:]
    m = rest.max(axis=1, keepdims=True)
    lse = (m + np.log(np.exp(rest - m).sum(axis=1, keepdims=True)))[:, 0]
    return lse - logits[:, 0]


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class Encoder:
    def __init__(self, onnx_dir: Path, freeze_encoder: dict, threads: int = 0, verify: bool = True) -> None:
        import onnxruntime as ort
        from tokenizers import Tokenizer

        manifest = json.loads((onnx_dir / "manifest.json").read_text())
        if verify:
            for rel, digest in manifest["files_sha256"].items():
                got = sha256_file(onnx_dir / rel)
                if got != digest:
                    raise RuntimeError(f"encoder file {rel}: sha256 {got[:12]} != manifest {digest[:12]}")
        self.max_len = int(freeze_encoder["max_len"])
        cal = freeze_encoder["calibration"]
        self.a, self.b = float(cal["a"]), float(cal["b"])
        self.cutoffs = {k: float(v["score_logit"]) for k, v in freeze_encoder["cutoffs"].items()}
        self.tok = Tokenizer.from_file(str(onnx_dir / manifest["tokenizer"]))
        self.tok.enable_truncation(max_length=self.max_len)
        self.tok.no_padding()
        self.pad_id = int(manifest.get("pad_token_id", 0))
        opts = ort.SessionOptions()
        if threads:
            opts.intra_op_num_threads = threads
        self.sessions = [ort.InferenceSession(str(onnx_dir / m), opts, providers=["CPUExecutionProvider"])
                         for m in manifest["members"]]
        self.input_names = [i.name for i in self.sessions[0].get_inputs()]
        self.manifest = manifest

    def score_logits(self, texts: list[str]) -> list[float]:
        """Calibrated score logits, one per text. One text per run: no padding, so no padding effects on CPU."""
        out = []
        for e in self.tok.encode_batch(texts):
            ids = np.asarray([e.ids], dtype=np.int64)
            feed = {"input_ids": ids, "attention_mask": np.ones_like(ids)}
            feed = {k: v for k, v in feed.items() if k in self.input_names}
            z = float(np.mean([gate_logit(s.run(None, feed)[0].astype(np.float64))[0] for s in self.sessions]))
            out.append(self.a * z + self.b)
        return out

    def forwards(self, score_logit: float, traffic: str) -> bool:
        return score_logit >= self.cutoffs[traffic]
