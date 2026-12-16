# The register and the agent registry

## The register

The register lists the company's secrets, one entry per secret. The decoder judges every request against it, the
rules layer matches its names and aliases, and the policy uses each entry's audiences and destinations.

Edit it on the admin UI's Register page, import a YAML file there, or use the CLI:

```bash
uv run src/gateway/cli.py import-register examples/register.yaml
```

Every change is a new version; an old version can be re-activated from the Versions page. An entry is never deleted:
mark it **public** once the secret is out, and it is no longer sent to the decoder or matched.

```yaml
company_id: example
company_name: Brightwater Components GmbH
register:
  - id: R1
    name: Project Falcon
    aliases: [Falcon, PF-26]
    category: m_and_a
    severity: strictly_confidential
    description: >-
      Planned acquisition of Holm Sensorik GmbH (Munich) for about EUR 40M. Signing is planned for Q3.
    public_facts:
      - Brightwater wants to grow in sensor modules.
    allowed_audiences: [board, executive_team, corporate_development, legal]
    allowed_destinations: [internal_only]
    owner: head_corporate_development
    review_by: "2027-06-30"
```

| field | seen by | meaning |
|---|---|---|
| `id` | decoder, decisions | `R<number>`, unique; the decoder names entries by it |
| `name` | decoder, rules | the secret's name or codename |
| `aliases` | decoder, rules | other names, codenames, abbreviations; matched exactly by L1 (after normalization) |
| `category` | decoder | one of the categories below |
| `severity` | decoder, policy | `potentially_sensitive`, `confidential` or `strictly_confidential` |
| `description` | decoder | what the secret is, with the figures and facts that make it secret. Be concrete: the decoder catches paraphrases and approximate figures of what is written here. |
| `public_facts` | decoder | what is already public, so mentioning it is not a leak |
| `allowed_audiences` | policy | groups that may know it (matched against the caller's `sg_groups`); `all_employees` for everyone |
| `allowed_destinations` | policy | where it may be sent, up to the widest level listed (see [policy.md](policy.md#destinations)) |
| `owner`, `review_by` | admin UI | who owns the entry and when to review it |

Categories: `m_and_a`, `process`, `product_rnd`, `customer`, `supplier_pricing`, `finance`, `quality`,
`strategy_restructuring`, `hr`, `ip_patents`, `ot_security` (`src/gateway/taxonomy/categories.yaml`).

Audiences: `board`, `executive_team`, `corporate_development`, `legal`, `finance`, `controlling`, `hr`,
`works_council`, `rnd`, `engineering`, `production`, `quality`, `purchasing`, `sales`, `key_account_team`,
`it_security`, `ot_engineering`, `project_team`, `all_employees` (`src/gateway/taxonomy/audiences_destinations.yaml`).

These lists are the vocabulary the decoder was trained with; the admin app accepts only these values.

### Writing good entries

- **One secret per entry.** "Plant Linden closure" and "Linden severance plan" are two entries if they can leak
  separately.
- **Put the secret in the description:** the numbers, names, dates and decisions. "Restructuring project" alone gives
  the decoder nothing to compare against.
- **List what is public.** A request about public facts is not a leak; without them, the decoder may flag it.
- **Aliases are exact matches.** Add codenames and internal abbreviations. Common words make L1 force the decoder
  on many harmless requests.
- **Keep it current.** Mark entries public when they are announced; a flagged request whose leak matches no entry
  takes `no_entry_action` (route to the safe destination by default).

The decoder sees the register as plain text, so the register is sensitive itself: it stays in the service's database
and in vLLM's requests, never in the decision log.

## The agent registry

Internal AI agents call external models through LiteLLM too. Register them so the policy knows what an agent can do
when one of its calls is flagged. Edit them on the Agents page or import YAML:

```bash
uv run src/gateway/cli.py import-agents examples/agents.yaml
```

```yaml
agents:
  - id: A2
    name: Purchasing mail agent
    type: procurement
    owner_department: purchasing
    purpose: Drafts and sends supplier e-mails about price changes.
    tools:
      - name: search_suppliers
      - name: send_email
```

- The agent's LiteLLM key carries `sg_agent_id: A2` in its metadata.
- **Side-effect tools** are tools that change something (`send_*`, `create_*`, `update_*`, `delete_*`, `post_*`,
  `submit_*`, `approve_*`, `pay_*` and similar). The import marks them by name; correct them on the Agents page.
- **`on_flag`:** what happens to a flagged call that the policy would route to the safe destination. `block` for an
  agent with side-effect tools (a model switch in the middle of a run that sends e-mails or writes records is risky),
  `route_safe` for the others. Unregistered agents get the policy's `unregistered_agent_on_flag`.
- Once a run is routed or blocked, its later calls stay so (sessions). After a switch to the safe destination, the
  plugin blocks a repeated side-effect tool call (HTTP 409).
