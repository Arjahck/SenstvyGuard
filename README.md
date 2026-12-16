<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="ui/public/brand/lockup-on-dark.svg">
    <img alt="SenstvyGuard" src="ui/public/brand/lockup-on-light.svg" width="320">
  </picture>
</p>

<p align="center">
  A self-hostable guardrail for LLM gateways that stops confidential company information from leaving in prompts.
</p>

<p align="center">
  <a href="https://huggingface.co/ArthurRapp/SenstvyGuard">Models on Hugging Face</a> ·
  <a href="docs/deployment.md">Deployment</a> ·
  <a href="docs/policy.md">Policy</a> ·
  <a href="docs/api.md">API</a> ·
  <a href="LICENSE">Apache-2.0</a>
</p>

---

Employees paste internal documents into external chat assistants. Internal AI agents send tool results to external
models. SenstvyGuard sits in the LLM gateway and checks every request against the company's **register** of secrets
before it leaves: one entry per secret, with a name, aliases, a description, the facts that are public, a severity,
who may know it and where it may go.

It catches more than keywords: paraphrases, approximate figures, details that let a reader reconstruct a secret,
pieces spread over several turns, cross-lingual leaks (English, German, French) and evasion (encoded or spaced-out
codenames, role-play framing). It covers both chat traffic and agent calls (system prompt, task, tool calls and tool
results).

For each request it returns one action:

| action | what the gateway does |
|---|---|
| `allow` | forwards the request unchanged |
| `warn` | forwards it and logs the decision |
| `route_safe` | sends it to the safe destination instead (an approved model, for example a self-hosted or EU-hosted one) |
| `block` | answers HTTP 403 with a generic message |

## How it works

<p align="center"><img src="docs/images/architecture.svg" alt="Architecture: the client sends its request to LiteLLM; the SenstvyGuard plugin asks the decision service, which runs L1 rules, L2 encoder, L3 decoder and L4 policy; the gateway then forwards, reroutes or blocks the request." width="900"></p>

A LiteLLM plugin sends each request to the **decision service**, which normalizes it (OpenAI Chat Completions,
Anthropic Messages, OpenAI Responses) and runs four layers:

1. **L1 rules:** exact aliases from the register (matched as HMACs, after Unicode, homoglyph, URL and base64
   normalization), credential patterns (cloud keys, tokens, private keys) and the admin's own regexes (RE2).
2. **L2 encoder:** a small mmBERT classifier on CPU that clears clearly harmless requests (about half of them)
   without calling the decoder.
3. **L3 decoder:** a fine-tuned Qwen3.5-4B, served by vLLM, judges the request against the register and names the
   entries it discloses.
4. **L4 policy:** turns the result into an action from each entry's allowed destinations and audiences, the caller's
   groups, the requested model and the rollout mode.

Agent runs are tracked without a session ID: the service hashes message prefixes, so the encoder sees only what a
call adds, and a run that was routed or blocked at one call stays so. Decisions are logged without request text.
Details: [docs/architecture.md](docs/architecture.md).

## Models and results

The models are on Hugging Face: [ArthurRapp/SenstvyGuard](https://huggingface.co/ArthurRapp/SenstvyGuard)
(Apache-2.0). The service uses the frozen v1 set: `decoder-4b/` (or the smaller `decoder-2b/`), `encoder/onnx/`, and
the freeze file with every threshold and cut-off, which is also in this repository (`configs/freeze_v1.json`).

On held-out test companies (never seen in training or tuning; thresholds set on validation and frozen first), the 4B
decoder at its threshold:

| | |
|---|---:|
| chat: strictly confidential leaks caught | 99.5% |
| chat: indirect leaks caught | 86.9% |
| chat: false alarms per 1,000 harmless requests | 17.5 |
| agent calls: strictly confidential calls caught | 97.1% |
| agent runs with a strictly confidential call, caught at some call | 100% (71/71) |

The zero-shot Qwen3.5-9B caught 61.8% of the indirect chat leaks with 65.8 false alarms per 1,000. The training data
is synthetic, so measure on your own traffic before relying on these numbers. The model card has the full results
and limitations.

## Quick start

Requirements: Python 3.12 with [uv](https://docs.astral.sh/uv/), Node.js 22.12+ (or 20.19+) for the admin UI, Docker for LiteLLM,
and an NVIDIA GPU with 12 GB or more for the decoder (the encoder runs on CPU).

**1. Set up the service with the example register** (a fictional company, `examples/register.yaml`):

```bash
git clone https://github.com/Arjahck/SenstvyGuard.git && cd SenstvyGuard
uv sync
uv run src/gateway/cli.py import-register examples/register.yaml
uv run src/gateway/cli.py import-agents examples/agents.yaml
uv run src/gateway/cli.py init-policy
uv run src/gateway/cli.py set-admin-password
(cd ui && npm ci && npm run build)
```

**2. Get the models** (or skip this step and run `uv run src/gateway/tools/fake_vllm.py` for a plumbing-only decoder
that answers from `[[leak:R8]]`-style markers):

```bash
uv tool install "huggingface_hub[cli]"
hf download ArthurRapp/SenstvyGuard --include "decoder-4b/*" "encoder/onnx/*" --local-dir var/models

# on the GPU machine (tested with vLLM 0.34.0)
vllm serve var/models/decoder-4b --served-model-name senstvyguard-4b --api-key "$SG_VLLM_KEY" \
  --quantization fp8 --language-model-only --max-model-len 20480
```

**3. Start the decision service, the admin app and LiteLLM:**

```bash
export SG_DECIDE_KEY=$(openssl rand -hex 24) SG_HMAC_KEY=$(openssl rand -hex 32) SG_VLLM_KEY=...  # vLLM's --api-key
uv run src/gateway/cli.py serve decide      # :8700
uv run src/gateway/cli.py serve admin       # :8701, admin UI at http://127.0.0.1:8701

cd deploy/gateway && cp .env.example .env   # set SG_DECIDE_KEY to the same value, and the other secrets
docker compose up -d                        # LiteLLM on :4000 with the SenstvyGuard plugin
```

Clients now call LiteLLM on `http://127.0.0.1:4000` with a virtual key. `uv run src/gateway/tools/demo.py` sends a
set of chat and agent requests through it and prints what happened to each. The full walkthrough, including
production notes, is in [docs/deployment.md](docs/deployment.md).

## Admin UI

The admin app edits the register, the policy and the agent registry (every save is a version that can be restored),
shows the decision log with a drill-down per decision, and issues read-only API keys for a SIEM.

<p align="center"><img src="docs/images/admin-overview.png" alt="Admin UI overview: requests, routed or blocked, encoder clear rate, fail-closed count, actions, deciding layers, service health and the most matched register entries" width="820"></p>

<details>
<summary>Policy page</summary>
<p align="center"><img src="docs/images/admin-policy.png" alt="Admin UI policy page: destinations, actions, custom patterns, fail-closed, channels, evidence and the block message" width="820"></p>
</details>

## Documentation

| page | contents |
|---|---|
| [docs/architecture.md](docs/architecture.md) | the pipeline, sessions, what is stored |
| [docs/deployment.md](docs/deployment.md) | models, vLLM, the services, LiteLLM, production checklist |
| [docs/configuration.md](docs/configuration.md) | `configs/gateway.yaml` and the environment variables |
| [docs/register.md](docs/register.md) | register entries and the agent registry |
| [docs/policy.md](docs/policy.md) | actions, destinations, audiences, custom patterns, fail-closed, evidence |
| [docs/api.md](docs/api.md) | the decide API, health, and the decision export for a SIEM |

## Repository layout

```
src/gateway/         decision service: normalize, rules (L1), encoder (L2), decoder (L3), policy (L4), sessions, store
  decide_app.py      POST /v1/decide for the gateway plugin (:8700)
  admin_app.py       admin API, decision export and the built UI (:8701)
  prompt.py          the decoder prompt, byte-identical to training
  tools/             fake_vllm.py (plumbing-only decoder), demo.py (requests through LiteLLM)
deploy/gateway/      LiteLLM (pinned by digest) + Postgres, the guardrail plugin
ui/                  admin UI (Vite, React, Tailwind, Oxide design system)
configs/             gateway.yaml, freeze_v1.json (thresholds, cut-offs, hashes of the frozen models)
prompts/             decoder_v1.md, the decoder's prompt template
examples/            a fictional register and agent registry
tests/               uv run pytest
```

## Status

v1 works end to end with LiteLLM and has been checked against the frozen evaluation: on every validation request,
the service renders byte-identical decoder prompts and encoder inputs, and its decisions match the evaluation's
within FP8 serving noise. Not built yet:

- pseudonymization as a fifth action;
- adapters for other gateways (ICAP, Envoy);
- OIDC login and approval roles for the admin UI (it has one local admin password);
- push export to a SIEM (the API is pull only);
- chunking of very long agent calls (above the decoder's 20K-token context they fail closed);
- a duplicate tool-call check for streamed responses after a model switch (only non-streamed responses are checked).

## License

Apache-2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE). The admin UI includes files from the Oxide web console
under the MPL-2.0 ([ui/THIRD_PARTY_NOTICES.md](ui/THIRD_PARTY_NOTICES.md)). The models on Hugging Face are Apache-2.0
fine-tunes of Qwen3.5 (Apache-2.0) and mmBERT (MIT).

SenstvyGuard reduces the risk of disclosure; it doesn't remove it. Use it together with access control, logging and
human review.
