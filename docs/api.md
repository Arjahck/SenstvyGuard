# API

Two apps, two kinds of clients:

| app | endpoint | auth | for |
|---|---|---|---|
| decide (:8700) | `POST /v1/decide`, `GET /v1/config` | `Authorization: Bearer $SG_DECIDE_KEY` | the gateway plugin, or your own adapter |
| decide (:8700) | `GET /health` | none | monitoring |
| admin (:8701) | `GET /api/v1/decisions`, `GET /api/v1/decisions/{id}` | `Authorization: Bearer sgk_...` (API key) | a SIEM or another tool |
| admin (:8701) | `/api/...` | session cookie + `X-SG-Admin: 1` | the admin UI only |

## `POST /v1/decide`

The LiteLLM plugin calls it for every request. Any other gateway or proxy can call it the same way and enforce the
answer.

```bash
curl -s http://127.0.0.1:8700/v1/decide -H "Authorization: Bearer $SG_DECIDE_KEY" \
  -H "Content-Type: application/json" -d '{
  "api": "openai_chat",
  "model": "gpt-ext",
  "body": {"messages": [{"role": "user", "content": "Draft a press note on our purchase of a Munich sensor firm for around 40 million."}]},
  "identity": {"key_alias": "alice", "metadata": {"sg_groups": ["sales"], "sg_department": "sales"}},
  "run_id": null
}'
```

| field | meaning |
|---|---|
| `api` | `openai_chat`, `anthropic_messages` or `openai_responses` |
| `model` | the model name the client asked for (mapped to a destination class by the policy) |
| `body` | the request as the client sent it: `messages` / `system` / `input` / `instructions` / `tools` |
| `identity` | who is calling, as the gateway authenticated them: `key_alias`, `user_id`, `team_id`, `team_alias`, `metadata` (`sg_groups`, `sg_agent_id`, `sg_department`) |
| `run_id` | optional conversation or run ID (the plugin passes the header `x-sg-run-id`) |

Response:

```json
{
  "decision_id": "3f0c…",
  "action": "block",
  "target_model": null,
  "base_action": "block",
  "mode": "enforce",
  "reason": "not_allowed_at_safe_destination",
  "layer": "L4",
  "traffic": "chat",
  "label": "strictly_confidential",
  "severity": "strictly_confidential",
  "entries": ["R1"],
  "call": 0,
  "fail_closed_action": "block",
  "side_effect_tools": [],
  "message": "This request was stopped by your company's confidentiality policy.",
  "policy_version": 1,
  "register_version": 1
}
```

| field | meaning |
|---|---|
| `action` | what to do: `allow`, `warn`, `route_safe` (send to `target_model`), `block` (show `message`) |
| `base_action`, `mode` | the action before the channel's mode (`audit` / `warn` / `enforce`) changed it |
| `reason` | why, for example `clear`, `credential`, `flagged_no_entry`, `destination_not_allowed`, `outside_audience`, `pattern`, `sticky(...)`, or a fail-closed reason (`decoder_timeout`, `decoder_unavailable`, `too_long`) |
| `layer` | the deciding layer: `L1` rules, `L2` encoder, `L3` decoder, `L4` policy, `session`, `fail_closed` |
| `label`, `severity`, `entries` | the decoder's label, the highest severity among the entries, the register entries involved |
| `call` | the call's index in an agent run (0 for chat) |
| `fail_closed_action` | what to do if this service can't answer next time; cache it |
| `side_effect_tools` | for a registered agent: its tools with side effects (for the post-call duplicate check) |

## `GET /v1/config`

What an adapter needs when the service is unreachable: `fail_closed` per traffic type, `safe_destination`,
`block_message`, `policy_version`. The plugin refreshes it every 60 seconds.

## `GET /health`

```json
{"ok": true, "decoders": {"4b": true}, "encoder": true, "prompt": "decoder_v1", "rules": true, "...": "..."}
```

## Decision export for a SIEM

Create a key on the admin UI's **API keys** page (name and expiry: 30 days, 90 days, 1 year or never). It is shown
once; only its SHA-256 is stored. A key has one scope, `decisions:read`: it reads the decision log, never request
text or evidence, and can't reach the admin API. Revoke it on the same page; it stops working at once.

### `GET /api/v1/decisions`

Oldest first, with a cursor.

| parameter | meaning |
|---|---|
| `after` | the `next_after` of the previous response (0 to start) |
| `limit` | 1 to 1,000 (default 100) |
| `since` | only decisions after this Unix time |
| `action`, `channel`, `layer` | filters, for example `action=block`, `channel=agents`, `layer=L3` |
| `flagged` | `true`: only decisions that were not allowed |

```json
{"decisions": [{"seq": 41, "time": "2026-12-15T09:12:03.512000+00:00", "id": "3f0c…", "channel": "chat",
                "action": "block", "layer": "L4", "reason": "not_allowed_at_safe_destination", "entries": ["R1"],
                "s_dec": 0.98, "s_enc": 0.41, "caller": "9be1…", "policy_version": 1, "register_version": 1,
                "trace": {"…": "…"}}],
 "next_after": 41, "has_more": false}
```

The fields are the decision log's: IDs, channel, API, hashed caller, agent ID, department, model, action, base
action, mode, layer, reason, label, severity, entries, rule hits (alias entries, credential kinds, pattern names),
encoder and decoder scores, latencies per layer, document versions and the metadata trace.

Poll it: keep the last `next_after` and send it back as `after`; `has_more` says whether to fetch again at once.

```bash
K=sgk_...; A=0
while :; do
  r=$(curl -s -H "Authorization: Bearer $K" "http://127.0.0.1:8701/api/v1/decisions?after=$A&limit=500")
  echo "$r" | jq -c '.decisions[]' >> decisions.ndjson      # or forward to the SIEM
  A=$(echo "$r" | jq .next_after)
  [ "$(echo "$r" | jq .has_more)" = true ] || sleep 30
done
```

Filebeat's `httpjson` input and Logstash's `http_poller` can do the same. Push export (syslog, webhook) is not built.

### `GET /api/v1/decisions/{id}`

One decision: `{"decision": {...}}`, same fields.

The admin app binds to localhost. For a SIEM on another host, put TLS in front and expose only `/api/v1/`.
