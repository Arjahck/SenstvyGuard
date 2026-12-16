# Policy

The policy turns the classifiers' output into one action: `allow`, `warn`, `route_safe` or `block`. Edit it on the
admin UI's Policy page; every save is a version, and changes apply to the next request. `cli.py init-policy` creates
the default below.

```yaml
safe_destination: sg-safe                 # a model_name in LiteLLM's model_list
destinations: {sg-safe: approved_vendor_llm}
default_destination_class: any_llm        # every model not listed above
credential_action: block
not_allowed_action: block
no_entry_action: route_safe
outside_audience_action: route_safe
fail_closed_action: block
unregistered_agent_on_flag: route_safe
channels:
  chat:   {mode: enforce, model: 4b, encoder: true, fail_closed_action: null}
  agents: {mode: enforce, model: 4b, encoder: true, fail_closed_action: null}
block_message: This request was stopped by your company's confidentiality policy.
evidence: {enabled: false, retention_days: 30, actions: [warn, route_safe, block]}
patterns: []
```

## Destinations

Destinations are ordered from most to least restrictive:

| level | class | meaning |
|---|---|---|
| 0 | `internal_only` | no LLM at all |
| 1 | `internal_model` | a self-hosted model |
| 2 | `approved_vendor_llm` | an approved external provider (for example under a DPA, EU-hosted) |
| 3 | `any_llm` | any external model |

Each model name clients can ask for maps to a class (`destinations`, else `default_destination_class`). An entry
allows every class up to the widest one in its `allowed_destinations`. When a request discloses several entries, the
strictest entry decides.

## How a decision is made

1. **Credential** in the request (L1): `credential_action` (block by default), whatever the decoder says.
2. **Not flagged** by the decoder (or cleared by the encoder): `allow`.
3. **Flagged, but no active register entry named:** `no_entry_action` (route to the safe destination by default:
   it looks internal but isn't registered yet).
4. **Flagged with entries:**
   - the requested model's class is allowed for every entry: `allow`;
   - else the safe destination's class is allowed: `route_safe`;
   - else `not_allowed_action` (block by default), for example an `internal_only` entry when the safe destination is
     an external provider.
5. **Audience:** if the action is not a block and the caller's groups are outside an entry's `allowed_audiences`, the
   action becomes at least `outside_audience_action`.
6. **Custom patterns** with an action set a minimum (see below).
7. A `route_safe` for a request already sent to the safe destination becomes `allow`.
8. **Agents:** a `route_safe` for agent traffic becomes `block` when the agent's `on_flag` is `block` (registered
   agents) or `unregistered_agent_on_flag` is `block`.
9. **Mode** of the channel: `enforce` applies the action; `warn` turns `route_safe` and `block` into `warn`; `audit`
   allows everything and only logs. The decision log keeps both the action before the mode (`base_action`) and after.
10. **Session:** the action is never weaker than the strictest earlier action in the same conversation or agent run.

Every decision records these steps in its trace, which the decision drill-down shows.

## Channels

`chat` and `agents` each have:

| setting | meaning |
|---|---|
| `mode` | `audit`, `warn` or `enforce`. Start with `audit`, read the decision log, then tighten. |
| `model` | the decoder: `4b` (recommended) or `2b` (smaller, weaker), among the decoders in `configs/gateway.yaml` |
| `encoder` | `true`: the encoder clears harmless requests before the decoder. `false`: everything goes to the decoder. |
| `fail_closed_action` | overrides the default fail-closed action for this channel; empty = the default |

## Fail-closed

When the decision service or the decoder can't answer (down, timeout, a request longer than the decoder's context),
`fail_closed_action` applies: `block` (default) or `route_safe`. `route_safe` sends text nobody checked to the safe
destination. The plugin caches the setting, so it applies even when the service is unreachable.

## Custom patterns

Regular expressions for identifiers the register can't list one by one: customer numbers, project codes, IBANs,
internal hostnames. They run in L1, before the models.

```yaml
patterns:
  - name: Customer number
    pattern: \bKD-\d{6}\b
    ignore_case: true
    action: decoder          # decoder | warn | route_safe | block
    entry: R4                # optional: a register entry recorded with the decision
```

- **Syntax:** RE2, like most regex without backreferences or lookarounds, so matching stays linear. A pattern is
  checked on save: invalid syntax, more than 1,000 characters, or a pattern that matches empty text is refused. At
  most 200 patterns.
- **Actions:**
  - `decoder`: the request goes to the decoder, skipping the encoder (like an alias hit);
  - `warn`, `route_safe`, `block`: a minimum action. The models can only make the decision stricter. A `block`
    pattern decides in L1 without calling the models.
- **Scanned:** users' messages, system prompts and agent tool results (an agent call's new blocks), also after URL and
  base64 decoding.
- **Try before saving:** the Policy page's test box checks a sample text against the unsaved patterns and the
  credential rules, and stores nothing.
- **Logged:** a decision records the pattern's name, never the matched text.

## Evidence

Off by default: decisions hold IDs, scores and the policy steps, never request text. With `evidence.enabled`, flagged
decisions whose action is in `evidence.actions` also store what the layers saw and the decoder's one-sentence reason,
for remediation and to improve the register.

- Credentials are masked first; the text is encrypted with AES-256-GCM (`SG_EVIDENCE_KEY`, on both the decide and the
  admin app), bound to its decision ID.
- It is deleted after `retention_days` (1 to 365).
- Every reveal in the decision drill-down is logged.
- Saving the policy with evidence on is refused when the key is missing. Changing the key makes stored evidence
  unreadable.

Stored request text can contain personal data: cover it in your data protection assessment (and, where it applies,
the works agreement) before turning it on.

## Block message

`block_message` is what users and agents see on a block. Keep it generic: a message that names the entry would tell
someone probing the policy what is in the register.
