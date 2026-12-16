# SenstvyGuard service: notes for contributors and coding agents

The decision service, LiteLLM plugin and admin UI of SenstvyGuard. The models, training data and evaluation live
elsewhere (models: https://huggingface.co/ArthurRapp/SenstvyGuard). Start with README.md and docs/architecture.md.

## Parity rules (don't break the frozen models)
- The models were trained and evaluated on inputs rendered by `src/gateway/prompt.py` (decoder prompt),
  `src/gateway/blocks.py` (encoder blocks of agent calls) and `src/gateway/normalize.py` (API formats → messages);
  `src/gateway/labels.py` reads the answer and the score exactly as the evaluation that set the thresholds.
- Don't change their output. Any change there must keep every validation prompt and block byte-identical; the model
  repository's parity test checks that.
- `prompts/decoder_v1.md` and `configs/freeze_v1.json` are frozen (the service checks the template's SHA-256 against
  the freeze at startup). `RULE_HITS` and `SESSION` stay "none".

## Commands
```
uv sync && uv run pytest -q                    # tests need no models
(cd ui && npm ci && npm run build)             # admin UI -> ui/dist
uv run src/gateway/tools/fake_vllm.py          # plumbing-only decoder on :8000
uv run src/gateway/cli.py serve decide|admin   # :8700 / :8701
```

## Conventions
- Events never hold request text; evidence is opt-in and encrypted (`src/gateway/evidence.py`).
- LiteLLM and Postgres images are pinned by digest (`deploy/gateway/docker-compose.yml`); verify new digests with
  cosign, never auto-update.
- `ui/src/vendor/oxide/` files are MPL-2.0: keep their headers and list changes in `ui/THIRD_PARTY_NOTICES.md`.
