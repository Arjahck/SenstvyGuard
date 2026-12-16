# Configuration

The service reads `configs/gateway.yaml` (or the file given with `--config` before the command:
`uv run src/gateway/cli.py --config my.yaml serve decide`). Relative paths are relative to the repository root.
Secrets never go in the file: it names environment variables instead.

What the models need (thresholds, cut-offs, calibration, serving settings, the prompt's SHA-256) is in
`configs/freeze_v1.json`, the same file as `freeze_v1.json` on Hugging Face. Don't edit it: the thresholds belong to
the frozen models.

## `configs/gateway.yaml`

| key | default | meaning |
|---|---|---|
| `freeze` | `configs/freeze_v1.json` | the frozen model settings |
| `db` | `var/sg.db` | SQLite database shared by the decide and admin apps |
| `decide.host`, `decide.port` | `127.0.0.1`, `8700` | where the decide app listens |
| `decide.api_key_env` | `SG_DECIDE_KEY` | variable with the bearer key the plugin sends; unset = no auth (local dev only) |
| `admin.host`, `admin.port` | `127.0.0.1`, `8701` | where the admin app listens |
| `admin.ui_dir` | `ui/dist` | the built admin UI |
| `admin.decide_url` | `http://127.0.0.1:8700` | the decide app, for the health panel |
| `hmac_key_env` | `SG_HMAC_KEY` | variable with the HMAC key for the alias matcher and caller hashes; unset = random per process |
| `evidence_key_env` | `SG_EVIDENCE_KEY` | variable with the AES-256 key (base64) for opt-in evidence |
| `decoders.<name>.url` | `http://127.0.0.1:8000/v1/chat/completions` | vLLM's chat completions endpoint |
| `decoders.<name>.served_name` | the freeze's | vLLM's `--served-model-name` |
| `decoders.<name>.api_key_env` | `SG_VLLM_KEY` | variable with vLLM's `--api-key` |
| `decoders.<name>.timeout_s` | `30` | after this, the decision fails closed (`decoder_timeout`) |
| `encoder.dir` | `var/models/encoder/onnx` | the ONNX encoder (`manifest.json`, `m1..m3/model.onnx`, `tokenizer.json`) |
| `encoder.threads` | `4` | ONNX Runtime intra-op threads (0 = its default) |
| `sessions.ttl_s` | `86400` | how long a conversation's state is kept |
| `sessions.max_items` | `200000` | prefix states kept in memory (LRU) |

Decoder names must be `4b` or `2b`, the names in the freeze. Only the decoders listed here can be chosen in the
policy. vLLM serves one model per server, so each decoder needs its own (another port or GPU).

## Environment variables

| variable | used by | meaning |
|---|---|---|
| `SG_DECIDE_KEY` | decide app, plugin | shared bearer key between the plugin and the decide app |
| `SG_HMAC_KEY` | decide app | HMAC key (any long random string); keep it stable, or caller hashes change |
| `SG_VLLM_KEY` | decide app | vLLM's `--api-key` |
| `SG_EVIDENCE_KEY` | decide and admin apps | 32 bytes, base64 (`openssl rand -base64 32`); needed to turn evidence on. Changing it makes stored evidence unreadable. |
| `SG_ADMIN_PASSWORD` | `cli.py set-admin-password` | sets the password without a prompt |
| `SG_DECIDE_URL` | plugin | the decide app as LiteLLM sees it (default `http://host.docker.internal:8700`) |
| `LITELLM_MASTER_KEY`, `POSTGRES_PASSWORD` | LiteLLM | in `deploy/gateway/.env` |
| `OPENAI_API_KEY`, `MISTRAL_API_KEY` | LiteLLM | provider keys for the example `model_list` |

## The freeze file

`configs/freeze_v1.json` holds, per decoder, the served model name, the vLLM request settings (temperature 0,
`max_tokens` 100, top-5 logprobs, thinking off) and the threshold; for the encoder, the calibration, the cut-offs per
traffic type and the maximum length; and the SHA-256 of every model file and of the prompt template. The service
reads only what it needs at runtime and checks the template's hash at startup.

| setting | 4B | 2B |
|---|---|---|
| decoder threshold (flag when score >) | 0.7598 | 0.6964 |
| encoder cut-off, chat (calibrated score) | 0.04019 | same encoder |
| encoder cut-off, agent calls | 0.03563 | same encoder |

The thresholds give at most 20 false alarms per 1,000 harmless chat requests on validation. The cut-offs forward
every real leak on validation.
