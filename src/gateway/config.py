"""Gateway configuration: configs/gateway.yaml plus the frozen models from configs/freeze_v1.json.

The freeze holds the decoders' thresholds and serving settings, the encoder's calibration and cut-offs, and the
prompt template's SHA-256. At startup the template is checked against it, so the service renders the exact prompt
the decoders were trained and evaluated with.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG = ROOT / "configs" / "gateway.yaml"


@dataclass
class Config:
    raw: dict
    freeze: dict
    root: Path

    @property
    def db_path(self) -> Path:
        return self.root / self.raw["db"]

    @property
    def prompt_version(self) -> str:
        return self.freeze["prompt"]["version"]

    def env(self, name_key: str | None) -> str | None:
        return os.environ.get(name_key) if name_key else None

    @property
    def decide_key(self) -> str | None:
        return self.env(self.raw["decide"].get("api_key_env"))

    @property
    def hmac_key(self) -> bytes:
        k = self.env(self.raw.get("hmac_key_env"))
        if k:
            return k.encode()
        if not hasattr(self, "_dev_key"):
            self._dev_key = secrets.token_bytes(32)  # dev only: hashes are not comparable across restarts
        return self._dev_key

    @property
    def evidence_key(self) -> bytes | None:
        """AES key for opt-in evidence (gateway.evidence); None = evidence can't be stored."""
        from gateway.evidence import parse_key
        return parse_key(self.env(self.raw.get("evidence_key_env")))

    @property
    def encoder_dir(self) -> Path:
        return self.root / self.raw["encoder"]["dir"]

    def decoder_names(self) -> list[str]:
        return [n for n in self.raw["decoders"] if n in self.freeze["decoders"]]


def check_prompt(freeze: dict) -> None:
    from gateway.prompt import template_path
    p = template_path(freeze["prompt"]["version"])
    got = hashlib.sha256(p.read_bytes()).hexdigest()
    if got != freeze["prompt"]["sha256"]:
        raise RuntimeError(f"{p.name}: sha256 {got[:12]} != freeze {freeze['prompt']['sha256'][:12]}; "
                           "the gateway must render the frozen prompt")


def load(path: Path | None = None, root: Path = ROOT) -> Config:
    raw = yaml.safe_load((path or DEFAULT_CONFIG).read_text())
    freeze = json.loads((root / raw["freeze"]).read_text())
    check_prompt(freeze)
    return Config(raw=raw, freeze=freeze, root=root)
