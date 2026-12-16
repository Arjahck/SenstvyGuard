"""The service renders the frozen prompt and reads the frozen settings (configs/freeze_v1.json)."""
from __future__ import annotations

import hashlib

from gateway import config as gconfig
from gateway.prompt import fill_template, template_path


def test_prompt_template_is_frozen():
    cfg = gconfig.load()  # raises if the template's SHA-256 differs from the freeze
    p = template_path(cfg.prompt_version)
    assert hashlib.sha256(p.read_bytes()).hexdigest() == cfg.freeze["prompt"]["sha256"]


def test_prompt_placeholders_filled():
    entry = {"name": "Project Falcon", "aliases": ["Falcon"], "category": "m_and_a", "severity": "strictly_confidential",
             "description": "Planned acquisition.", "public_facts": []}
    text = fill_template("decoder_v1", [("R1", entry)], "USER: hello")
    assert "{{" not in text and text.endswith("\n")
    assert "[R1] Project Falcon | aliases: Falcon | m_and_a | strictly_confidential" in text


def test_default_config_decoders_are_frozen():
    cfg = gconfig.load()
    assert cfg.decoder_names() and all(n in cfg.freeze["decoders"] for n in cfg.decoder_names())
