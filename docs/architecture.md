# Architecture

SenstvyGuard has three parts:

| part | where | port |
|---|---|---|
| **Gateway plugin**: a LiteLLM custom guardrail; asks the decision service and enforces its answer | `deploy/gateway/senstvyguard_guardrail.py` | in LiteLLM (:4000) |
| **Decide app**: `POST /v1/decide`, `GET /v1/config`, `GET /health` | `src/gateway/decide_app.py`, `service.py` | :8700 |
| **Admin app**: admin API, decision export, the built admin UI | `src/gateway/admin_app.py`, `ui/` | :8701 |

The decide app and the admin app share one SQLite database (`var/sg.db`): the admin app writes the register, policy
and agent documents; the decide app reads them and appends decision events. The models run outside the service: the
decoder in vLLM (GPU), the encoder in the decide app (ONNX Runtime, CPU).

![Architecture](images/architecture.svg)

## The plugin

The plugin is thin on purpose. No classifier runs in LiteLLM, and normalization lives in the service.

- **Pre-call:** it sends the request body, the requested model, the caller's identity (the virtual key and its team,
  with the metadata `sg_groups`, `sg_agent_id`, `sg_department`) and an optional run ID (header `x-sg-run-id`) to
  `/v1/decide`, then:
  - `allow`: the request goes on unchanged;
  - `warn`: it goes on; the decision is logged (header `x-senstvyguard-warning`, best effort);
  - `route_safe`: the plugin sets the model to the safe destination (a `model_name` in LiteLLM's `model_list`) and
    strips provider-specific history items (thinking blocks, reasoning items) first;
  - `block`: HTTP 403 with the policy's generic message.
- **Post-call** (non-streamed responses of switched requests): a tool call with the same name and arguments as one
  already in the history is logged, and blocked with HTTP 409 when the tool has side effects. A model that takes over
  a run must not repeat an action.
- **Fail-closed:** if the service can't answer, the plugin applies the policy's fail-closed action (`block` or
  `route_safe`), cached from the last answer or `GET /v1/config`. Before it has ever reached the service, it blocks.

## The pipeline

`normalize → L1 rules → L2 encoder → L3 decoder → L4 policy → session`

**Normalize** (`normalize.py`). OpenAI Chat Completions, Anthropic Messages and OpenAI Responses requests become the
message shape the models were trained on: system, user, assistant (with tool calls) and tool messages. Tool-call
arguments are parsed, tool results get the name of the call they answer, Responses `function_call` items are grouped
back into their assistant message. Tool definitions are dropped; images and files count only as attachments.

**Traffic type.** A request is agent traffic when the caller is a registered agent (key metadata `sg_agent_id`), or
when it declares tools or carries tool messages. Everything else is chat. The policy has a channel per type.

**L1 rules** (`rules.py`).
- *Aliases:* the register's aliases and names are matched as HMACs of normalized n-grams (case, accents, homoglyphs,
  invisible characters, number formats; also after URL and base64 decoding). The matcher never holds the alias text.
  An alias hit sends the request to the decoder, skipping the encoder.
- *Credentials:* private keys, cloud and LLM API keys, GitHub and Slack tokens, JWTs, URLs with passwords, assigned
  secrets. A hit is a policy input (`credential_action`, block by default).
- *Custom patterns:* the admin's regular expressions (RE2, linear time). A hit forces the decoder or sets a minimum
  action. See [policy.md](policy.md#custom-patterns).

Rule hits are never written into the decoder prompt (the models were trained with `RULE_HITS: none`).

**L2 encoder** (`encoder.py`). Three distilled mmBERT seeds as FP32 ONNX. The gate logit of each seed is
`logsumexp(logits[1:]) - logits[0]`; the stack takes the mean and applies the frozen Platt calibration. A request
whose calibrated score is below the cut-off of its traffic type is cleared without the decoder.
- Chat: the conversation is one input. A chat system prompt is scored and, if forwarded, judged on its own; both
  results are cached by text.
- Agent calls: the encoder sees only the blocks the call adds (call 0: the system prompt and the task; later calls:
  the new messages), cut into pieces of at most 6,000 characters. The call goes to the decoder when any block reaches
  the cut-off.

The encoder never sees the register, so it can only clear; it never flags on its own.

**L3 decoder** (`decoder.py`, `prompt.py`, `labels.py`). The frozen fine-tuned Qwen3.5 decoder, served by vLLM. The
prompt (`prompts/decoder_v1.md`) holds the active register (entries marked public are left out) and the whole
conversation or agent call. Generation is greedy, thinking off, with the top-5 logprobs. The score is
`1 - P(label starts with "allow")` at the label's first token; the request is flagged when the score is above the
frozen threshold. The answer also names the disclosed entries and the disclosure type (direct, paraphrase, indirect,
multi-turn mosaic, cross-lingual, evasion).

The prompt is rendered byte for byte as in training. At startup the service checks the template's SHA-256 against
`configs/freeze_v1.json`.

**L4 policy** (`policy.py`). Pure code: from the rule hits, the decoder's result, the register, the caller and the
requested model to one action. See [policy.md](policy.md).

## Sessions

LLM clients resend the whole history on every call, and most send no session ID. The service hashes every prefix of
the message list (`h_i = sha256(h_{i-1} + hash(message_i))`) and stores, for each decided call, the strictest action
so far in that lineage. The next call finds the longest prefix it shares with a stored one:

- the messages after it are the new content (the encoder sees only those);
- the stored action carries forward, so a run routed or blocked at one call stays so;
- a retried call (no new messages) gets the stored verdict.

Sessions are scoped by the caller identity plus the optional run ID. They are held in memory (LRU with a TTL), so the
decide app runs as **one worker**.

## What is stored

| table | contents |
|---|---|
| `docs` | versioned register, policy and agent documents; exactly one active version per kind |
| `events` | one row per decision: IDs, channel, API, hashed caller, agent ID, model, action, layer, reason, label, severity, entries, rule hits (alias entries, credential kinds, pattern names), scores, latencies, document versions, and a metadata trace (scores against cut-offs and thresholds per part, the policy steps) |
| `evidence` | opt-in, off by default: the text of flagged decisions, AES-256-GCM encrypted, with an expiry |
| `evidence_access` | every reveal of evidence in the admin UI |
| `api_keys` | SHA-256 of each decision-export key, never the key |
| `settings` | the admin password hash (scrypt) |

Events never hold request text, matched text or the decoder's free-text reason. Callers are stored as HMACs
(`SG_HMAC_KEY`).
