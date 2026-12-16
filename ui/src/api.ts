// Admin API client. Writes send X-SG-Admin: 1 (the API rejects cross-site writes without it); a 401 means login.
export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message)
  }
}

let onUnauthorized: () => void = () => {}
export const setUnauthorizedHandler = (f: () => void) => (onUnauthorized = f)

export async function api<T = unknown>(path: string, init: { method?: string; body?: unknown } = {}): Promise<T> {
  const method = init.method ?? 'GET'
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (method !== 'GET') headers['X-SG-Admin'] = '1'
  if (init.body !== undefined) headers['Content-Type'] = 'application/json'
  const r = await fetch(`/api${path}`, {
    method,
    headers,
    credentials: 'same-origin',
    body: init.body === undefined ? undefined : JSON.stringify(init.body),
  })
  if (r.status === 401 && path !== '/login') onUnauthorized()
  const text = await r.text()
  const data = text ? JSON.parse(text) : {}
  if (!r.ok) throw new ApiError(r.status, typeof data.detail === 'string' ? data.detail : r.statusText)
  return data as T
}

// ------------------------------------------------------------------ types (src/gateway/admin_app.py)
export type Action = 'allow' | 'warn' | 'route_safe' | 'block'
export type Entry = {
  id: string
  name: string
  aliases: string[]
  category: string
  severity: string
  description: string
  public_facts: string[]
  allowed_audiences: string[]
  allowed_destinations: string[]
  owner?: string
  review_by?: string
  public?: boolean
}
export type Register = { version: number | null; company_id: string | null; company_name: string | null; entries: Entry[] }
export type Channel = { mode: string; model: string; encoder: boolean; fail_closed_action: string | null }
export type Policy = {
  safe_destination: string
  destinations: Record<string, string>
  default_destination_class: string
  credential_action: Action
  not_allowed_action: Action
  no_entry_action: Action
  outside_audience_action: Action
  fail_closed_action: 'route_safe' | 'block'
  unregistered_agent_on_flag: 'route_safe' | 'block'
  channels: Record<'chat' | 'agents', Channel>
  block_message: string
  evidence: EvidenceSetting
  patterns: CustomPattern[]
}
export type CustomPattern = {
  name: string
  pattern: string
  ignore_case: boolean
  action: 'decoder' | 'warn' | 'route_safe' | 'block'
  entry: string | null
}
export type EvidenceSetting = { enabled: boolean; retention_days: number; actions: Action[] }
export type Agent = {
  id: string
  name: string
  type?: string
  owner?: string
  purpose?: string
  tools: string[]
  side_effect_tools: string[]
  on_flag: 'route_safe' | 'block'
}
export type ApiKey = {
  id: string
  name: string
  prefix: string
  scopes: string[]
  created_at: number
  created_by: string | null
  expires_at: number | null
  last_used_at: number | null
  revoked_at: number | null
}
export type Version = { version: number; created_at: number; author: string; note: string; active: number }
export type DecisionEvent = {
  id: string
  ts: number
  channel: string
  api: string
  caller: string
  agent_id: string | null
  department: string | null
  model: string
  action: Action
  base_action: Action
  mode: string
  layer: string
  reason: string
  label: string | null
  severity: string | null
  entries: string[]
  rule_aliases: string[]
  credentials: string[]
  patterns?: string[]
  s_dec: number | null
  s_enc: number | null
  decoder: string | null
  call: number
  lat_total: number | null
  lat_l1: number | null
  lat_l2: number | null
  lat_l3: number | null
  new_blocks: number | null
  policy_version: number | null
  register_version: number | null
  agents_version: number | null
  trace: Trace | null
  evidence: boolean
}

// The metadata trace of a decision (src/gateway/service.py): no request text.
export type TracePart = {
  part: 'conversation' | 'system' | 'call'
  call: number | null
  forwarded: boolean
  encoder?: { score: number; cutoff: number; blocks?: number; blocks_forwarded?: number }
  decoder?: {
    name: string
    s: number
    threshold: number
    flagged: boolean
    label: string | null
    severity: string | null
    type: string | null
    entries: string[]
    format: string
  }
}
export type PolicyStep = { step: string; [k: string]: unknown }
export type Trace = {
  traffic: string
  parts: TracePart[]
  policy_steps: PolicyStep[]
  target_model: string | null
  rules?: { alias_entries: string[]; credentials: string[]; patterns?: { name: string; action: string; entry: string | null }[]; texts: number }
  encoder_skipped?: string
  session?: { prior_action: Action; prior_decision: string; prior_reason: string }
  sticky_from?: string
  own_action?: Action
  retry_of?: string
  fail_closed_detail?: string
  evidence?: string
}
export type DetailEntry = Partial<Entry> & { id: string; sources: string[]; missing?: boolean }
export type DecisionDetail = {
  event: DecisionEvent
  entries: DetailEntry[]
  agent: Agent | null
  agent_registered: boolean
  policy: Policy
  evidence: { stored: boolean; was_stored: boolean; status: string | null; enabled_now: boolean; views: number }
}
export type Evidence = {
  evidence: {
    parts: { part: string; call: number | null; text: string; reason: string | null }[]
    rule_texts: string[]
    new_blocks: string[]
    truncated: boolean
  }
  created_at: number
  expires_at: number
}
export type Meta = {
  audiences: string[]
  destinations: string[]
  categories: string[]
  severities: string[]
  actions: Action[]
  modes: string[]
  decoders: string[]
  model_classes: string[]
  traffic: string[]
}
