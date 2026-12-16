# Deployment

This page runs the whole stack: the decoder in vLLM, the decision service with the encoder, the admin app, and
LiteLLM with the SenstvyGuard plugin. Commands run from the repository root unless a `cd` says otherwise.

## 1. Install

```bash
git clone https://github.com/Arjahck/SenstvyGuard.git && cd SenstvyGuard
uv sync                                  # Python 3.12 deps into .venv
(cd ui && npm ci && npm run build)       # admin UI -> ui/dist (Node 22.12+ or 20.19+)
uv run pytest -q                         # optional: the test suite needs no models
```

`ui/.npmrc` turns off npm install scripts.

## 2. Models

The models are on Hugging Face: [ArthurRapp/SenstvyGuard](https://huggingface.co/ArthurRapp/SenstvyGuard).

| folder | size | used by |
|---|---|---|
| `decoder-4b/` | ~9 GB (bf16 weights, served in FP8) | vLLM on a GPU |
| `decoder-2b/` | ~4.5 GB | vLLM, optional; weaker than the 4B |
| `encoder/onnx/` | ~3.6 GB (3 × FP32 ONNX + tokenizer) | the decide app, on CPU |

```bash
uv tool install "huggingface_hub[cli]"
hf download ArthurRapp/SenstvyGuard --include "encoder/onnx/*" --local-dir var/models          # service host
hf download ArthurRapp/SenstvyGuard --include "decoder-4b/*" --local-dir var/models            # GPU host
```

The decide app checks the encoder's hashes (`encoder/onnx/manifest.json`) at startup. Without the encoder it still
works: every request then goes to the decoder, which costs latency but not accuracy.

### Serve the decoder with vLLM

Use the settings the models were evaluated with (FP8 on the fly, text only). Tested with vLLM 0.34.0; the 4B fits a
12 GB GPU.

```bash
vllm serve var/models/decoder-4b --served-model-name senstvyguard-4b --api-key "$SG_VLLM_KEY" \
  --quantization fp8 --language-model-only --max-model-len 20480 --gpu-memory-utilization 0.8
```

Point `decoders.4b.url` in `configs/gateway.yaml` at it (default `http://127.0.0.1:8000/v1/chat/completions`) and
keep `served_name` equal to `--served-model-name`. For a GPU on another machine, use its address or an SSH tunnel
(`ssh -N -L 8000:localhost:8000 gpu-host`). Keep the vLLM port off the public network: requests carry the register.

**Without a GPU**, for plumbing only: `uv run src/gateway/tools/fake_vllm.py` serves a fake decoder on :8000. It is
not a classifier: it flags `[[leak:R5]]`-style markers (`[[ps]]` for a weak hint, `[[slow]]`, `[[toolong]]` for
timeouts and context errors) and allows everything else.

## 3. Register, agents, policy, admin password

```bash
uv run src/gateway/cli.py import-register examples/register.yaml   # or your own register, see register.md
uv run src/gateway/cli.py import-agents examples/agents.yaml       # optional
uv run src/gateway/cli.py init-policy                              # the default policy
uv run src/gateway/cli.py set-admin-password                       # or SG_ADMIN_PASSWORD=... for scripts
```

All of these can also be done in the admin UI later. Each import creates a new version of the document.

## 4. Run the decision service and the admin app

```bash
export SG_DECIDE_KEY=$(openssl rand -hex 24)     # shared with the LiteLLM plugin
export SG_HMAC_KEY=$(openssl rand -hex 32)       # alias matcher, caller hashes; keep it stable across restarts
export SG_VLLM_KEY=...                           # the vLLM --api-key
export SG_EVIDENCE_KEY=$(openssl rand -base64 32)  # optional, for opt-in evidence (both apps need it)

uv run src/gateway/cli.py serve decide           # terminal 1, :8700
uv run src/gateway/cli.py serve admin            # terminal 2, :8701 -> http://127.0.0.1:8701
```

`curl -s -H "Authorization: Bearer $SG_DECIDE_KEY" 127.0.0.1:8700/health` shows the decoders, the encoder and the
prompt version. The admin UI's Overview page shows the same.

## 5. LiteLLM with the plugin

`deploy/gateway/` runs LiteLLM and its Postgres with Docker Compose. Both images are pinned by digest; verify a new
LiteLLM digest with `cosign` before changing it (the command is in `docker-compose.yml`). Never let it auto-update.

```bash
cd deploy/gateway
cp .env.example .env        # LITELLM_MASTER_KEY, POSTGRES_PASSWORD, SG_DECIDE_KEY (same as the service), provider keys
docker compose up -d        # LiteLLM on 127.0.0.1:4000
```

`litellm_config.yaml` defines two model names:

| model name | provider | destination class (default policy) |
|---|---|---|
| `gpt-ext` | `openai/gpt-4o-mini` | `any_llm` (every model the policy doesn't list) |
| `sg-safe` | `mistral/mistral-small-latest` | `approved_vendor_llm`, the safe destination |

The `mock_response` lines let the demo run without provider keys. Remove them and set `OPENAI_API_KEY` and
`MISTRAL_API_KEY` in `.env` to call the real providers. Add your own models to `model_list` and give each a
destination class on the admin UI's Policy page.

The plugin runs on `pre_call` and `post_call` with `default_on: true`, so clients can't opt out.
`turn_off_message_logging: true` keeps prompt text out of LiteLLM's logs and callbacks.

### Identity

The policy needs to know who is calling. Create one LiteLLM virtual key per user, team or agent, with metadata on the
key or its team:

| metadata | meaning |
|---|---|
| `sg_groups` | the caller's groups, matched against each entry's `allowed_audiences` |
| `sg_department` | shown in the decision log |
| `sg_agent_id` | the agent's ID in the agent registry; marks the key's traffic as agent traffic |

```bash
curl -s http://127.0.0.1:4000/key/generate -H "Authorization: Bearer $LITELLM_MASTER_KEY" \
  -H "Content-Type: application/json" -d '{"key_alias": "alice", "metadata": {"sg_groups": ["purchasing"], "sg_department": "purchasing"}}'
```

The client-set OpenAI `user` field is never used as identity. Agents can send the header `x-sg-run-id` to keep
concurrent runs apart; without it, runs are told apart by their message history.

### Demo

```bash
set -a; . deploy/gateway/.env; set +a
uv run src/gateway/tools/demo.py
```

With the fake decoder, the example register and the default policy, the demo expects: a harmless chat goes to
`gpt-ext`; a leak of R8 (allowed at `approved_vendor_llm`) goes to `sg-safe`; a leak of R1 (`internal_only`) and a
credential get HTTP 403; a flagged request with no entry goes to `sg-safe`; an agent run is routed at the leaking call
and stays routed.

## Docker networking

LiteLLM reaches the decide app at `SG_DECIDE_URL` (default `http://host.docker.internal:8700`). Docker Desktop and
Colima forward that to a service bound to the host's `127.0.0.1`. On Linux Docker Engine they don't: bind the decide
app to the Docker bridge address (`decide.host: 172.17.0.1`, with a firewall rule so only containers reach it), or run
the decide app in a container on the same Compose network and set `SG_DECIDE_URL` to it.

## Production checklist

- **Secrets:** set `SG_DECIDE_KEY`, `SG_HMAC_KEY` and `SG_VLLM_KEY`. Without `SG_DECIDE_KEY` the decide API has no
  authentication; without `SG_HMAC_KEY` the alias matcher and caller hashes change at every restart.
- **One decide worker:** session state is in memory. Run one process; restart it to clear sessions.
- **Bind to localhost** (the default) and put TLS in front of anything that leaves the host. Expose the admin app only
  to admins; for a SIEM on another host, expose only `/api/v1/`.
- **Fail-closed** is a policy setting (block by default). With `route_safe`, requests nobody checked go to the safe
  destination.
- **Roll out in audit mode first:** set the channels' mode to `audit` (log only), review the decision log, then
  `warn`, then `enforce`.
- **Latency:** the encoder clears about half of the traffic on CPU. A request that reaches the 4B decoder adds about
  0.5 s on an RTX 4070 class GPU (the prompt holds the whole register; vLLM caches the shared instruction prefix).
- **Prompt length:** the prompt holds the whole register and the whole conversation or agent call. A request above
  the 20,480-token context fails closed (`too_long`). Registers above about 150 entries would need retrieval, which
  isn't built yet.
- **Backups:** `var/sg.db` holds every document version and the decision log.
