import { useEffect, useState } from 'react'

import { Security24Icon } from '@oxide/design-system/icons/react'
import { Button, Checkbox } from '@oxide/design-system/ui'

import { api, ApiError, type Action, type Meta, type Policy } from '../api'
import { useLoad } from '../components/bits'
import { Field, SelectField, TextArea, TextField } from '../components/fields'
import { useToast } from '../components/Toast'
import { PageHeader, PageTitle } from '../vendor/oxide/PageHeader'
import { PatternsEditor } from './PolicyPatterns'
import { VersionsModal } from './Versions'

const ACTIONS: Action[] = ['allow', 'warn', 'route_safe', 'block']
// A policy saved before the evidence setting existed (or served by an older admin service) has no `evidence`.
const DEFAULT_EVIDENCE: Policy['evidence'] = { enabled: false, retention_days: 30, actions: ['warn', 'route_safe', 'block'] }
// Same for `patterns` (custom patterns, 2026-12-16).
const normalize = (p: Policy | undefined | null): Policy | null =>
  p ? { ...p, evidence: { ...DEFAULT_EVIDENCE, ...(p.evidence ?? {}) }, patterns: p.patterns ?? [] } : null

function Section({ title, children, help }: { title: string; help?: string; children: React.ReactNode }) {
  return (
    <section className="border-secondary grid grid-cols-1 gap-6 border-t py-8 1000:grid-cols-[18rem_1fr]">
      <div>
        <h2 className="text-sans-lg text-raise">{title}</h2>
        {help && <p className="text-sans-md text-secondary mt-1">{help}</p>}
      </div>
      <div className="max-w-2xl">{children}</div>
    </section>
  )
}

export function PolicyPage() {
  const { data, reload } = useLoad<{ version: number | null; policy: Policy }>('/policy')
  const { data: meta } = useLoad<Meta>('/meta')
  const [p, setP] = useState<Policy | null>(null)
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)
  const [versions, setVersions] = useState(false)
  const toast = useToast()
  const loaded = normalize(data?.policy)
  useEffect(() => setP(normalize(data?.policy)), [data])
  if (!p || !meta) return null
  const set = <K extends keyof Policy>(k: K) => (v: Policy[K]) => setP({ ...p, [k]: v })
  const setCh = (t: 'chat' | 'agents', k: string, v: unknown) => setP({ ...p, channels: { ...p.channels, [t]: { ...p.channels[t], [k]: v } } })
  const dirty = JSON.stringify(p) !== JSON.stringify(loaded)
  const destRows = Object.entries(p.destinations)
  return (
    <>
      <PageHeader>
        <PageTitle icon={<Security24Icon />}>Policy</PageTitle>
        <div className="flex gap-2">
          <Button size="sm" variant="secondary" onClick={() => setVersions(true)}>
            Versions
          </Button>
        </div>
      </PageHeader>
      <p className="text-sans-md text-secondary -mt-10 mb-2">
        Version {data?.version ?? '– (defaults)'}. The policy turns the classifiers' output into one action: allow, warn, route to the safe
        destination, or block. Changes apply to the next request.
      </p>

      <Section title="Destinations" help="Each model name clients ask for maps to a destination class. A leaked entry may go to a class up to the widest of its allowed destinations.">
        <TextField label="Safe destination (model name)" value={p.safe_destination} onChange={set('safe_destination')} help="Where route_safe sends a request, e.g. sg-safe (Mistral). Must exist in LiteLLM's model_list." />
        <Field label="Model classes">
          <div className="flex flex-col gap-2">
            {destRows.map(([model, cls], i) => (
              <div key={i} className="flex gap-2">
                <input
                  className="sg-input"
                  value={model}
                  onChange={(e) => set('destinations')(Object.fromEntries(destRows.map(([m, c], j) => (j === i ? [e.target.value, c] : [m, c]))))}
                />
                <select
                  className="sg-input"
                  value={cls}
                  onChange={(e) => set('destinations')({ ...p.destinations, [model]: e.target.value })}
                >
                  {meta.model_classes.map((c) => (
                    <option key={c}>{c}</option>
                  ))}
                </select>
                <Button size="sm" variant="ghost" onClick={() => set('destinations')(Object.fromEntries(destRows.filter((_, j) => j !== i)))}>
                  Remove
                </Button>
              </div>
            ))}
            <div>
              <Button size="sm" variant="secondary" onClick={() => set('destinations')({ ...p.destinations, '': 'any_llm' })}>
                Add model
              </Button>
            </div>
          </div>
        </Field>
        <SelectField label="Any other model" value={p.default_destination_class} options={meta.model_classes} onChange={set('default_destination_class')} />
      </Section>

      <Section title="Actions" help="What happens in each case. Defaults: credentials and entries not allowed at the safe destination are blocked.">
        <SelectField label="Leaked entry, not allowed at the safe destination" value={p.not_allowed_action} options={ACTIONS} onChange={set('not_allowed_action')} help="e.g. internal_only entries when the safe destination is an outside provider." />
        <SelectField label="Flagged, but no register entry matches" value={p.no_entry_action} options={ACTIONS} onChange={set('no_entry_action')} help="Looks internal but isn't registered yet (register lag)." />
        <SelectField label="Caller outside the entry's audiences" value={p.outside_audience_action} options={ACTIONS} onChange={set('outside_audience_action')} />
        <SelectField label="Credential or key in the request" value={p.credential_action} options={ACTIONS} onChange={set('credential_action')} />
        <SelectField label="Unregistered agent, when flagged" value={p.unregistered_agent_on_flag} options={['route_safe', 'block'] as const} onChange={set('unregistered_agent_on_flag')} />
      </Section>

      <Section
        title="Custom patterns"
        help="Regular expressions for identifiers the register can't list one by one: customer numbers, project codes, IBANs, internal hostnames. Checked by the rules layer (L1) before the models."
      >
        <PatternsEditor patterns={p.patterns} onChange={set('patterns')} />
      </Section>

      <Section title="Fail-closed" help="What the LiteLLM plugin does when the decision service or the decoder can't answer. The plugin keeps the last value it received.">
        <SelectField label="Default" value={p.fail_closed_action} options={['block', 'route_safe'] as const} onChange={set('fail_closed_action')} help="route_safe sends text nobody checked to the safe destination." />
      </Section>

      <Section title="Channels" help="Rollout mode, decoder size and encoder gate per traffic type.">
        <div className="grid grid-cols-1 gap-6 1000:grid-cols-2">
          {(['chat', 'agents'] as const).map((t) => (
            <div key={t} className="sg-card">
              <h3 className="text-mono-sm text-secondary mb-4">{t}</h3>
              <SelectField label="Mode" value={p.channels[t].mode} options={meta.modes} onChange={(v) => setCh(t, 'mode', v)} help="audit: log only · warn: allow and flag · enforce" />
              <SelectField label="Decoder" value={p.channels[t].model} options={meta.decoders} onChange={(v) => setCh(t, 'model', v)} />
              <SelectField
                label="Fail-closed override"
                value={p.channels[t].fail_closed_action ?? ''}
                options={['block', 'route_safe'] as const}
                allowEmpty="use the default"
                onChange={(v) => setCh(t, 'fail_closed_action', v || null)}
              />
              <Checkbox checked={p.channels[t].encoder} onChange={(e) => setCh(t, 'encoder', e.target.checked)}>
                <span className="text-sans-md">Encoder gate (clear harmless requests before the decoder)</span>
              </Checkbox>
            </div>
          ))}
        </div>
      </Section>

      <Section
        title="Evidence (detailed traces)"
        help="Off by default: decisions keep only IDs, scores and the policy steps. On: flagged requests also keep their text and the decoder's reason, for remediation and to improve the models."
      >
        <Checkbox checked={p.evidence.enabled} onChange={(e) => set('evidence')({ ...p.evidence, enabled: e.target.checked })}>
          <span className="text-sans-md">Store the request text of flagged decisions</span>
        </Checkbox>
        <div className="mt-5">
          <Field label="Collect for" help="Which actions keep their text. A decision counts with its action before the audit/warn mode.">
            <div className="flex gap-4">
              {(['warn', 'route_safe', 'block'] as const).map((a) => (
                <Checkbox
                  key={a}
                  checked={p.evidence.actions.includes(a)}
                  onChange={(e) =>
                    set('evidence')({ ...p.evidence, actions: e.target.checked ? [...p.evidence.actions, a] : p.evidence.actions.filter((x) => x !== a) })
                  }
                >
                  <span className="text-sans-md">{a.replace('_', ' ')}</span>
                </Checkbox>
              ))}
            </div>
          </Field>
          <Field label="Retention (days)" help="Stored text is deleted after this many days (1–365). A change applies to newly stored text.">
            <input
              className="sg-input max-w-32"
              type="number"
              min={1}
              max={365}
              value={p.evidence.retention_days}
              onChange={(e) => set('evidence')({ ...p.evidence, retention_days: Number(e.target.value) })}
            />
          </Field>
        </div>
        <p className="sg-help">
          The text is encrypted with AES-256-GCM (key in SG_EVIDENCE_KEY on the decide and admin services), credentials are masked first, and every view in the
          decision drill-down is logged. Personal data in prompts is stored too: turning this on needs to be covered by the DPIA and the works agreement
          (Betriebsvereinbarung).
        </p>
      </Section>

      <Section title="Message" help="Shown to users and agents when a request is blocked. Keep it generic (probing protection).">
        <TextArea label="Block message" value={p.block_message} onChange={set('block_message')} rows={2} />
      </Section>

      <div className="bg-default border-secondary sticky bottom-0 -mx-(--content-gutter) flex items-center justify-end gap-3 border-t px-(--content-gutter) py-3">
        <input className="sg-input max-w-sm" placeholder="Note for this version (optional)" value={note} onChange={(e) => setNote(e.target.value)} />
        <Button size="sm" variant="secondary" disabled={!dirty} onClick={() => setP(loaded)}>
          Reset
        </Button>
        <Button
          size="sm"
          loading={busy}
          disabled={!dirty}
          onClick={async () => {
            setBusy(true)
            try {
              const r = await api<{ version: number }>('/policy', { method: 'PUT', body: { policy: p, note } })
              toast(`Policy v${r.version} is active`)
              setNote('')
              reload()
            } catch (err) {
              toast(err instanceof ApiError ? err.message : 'Save failed', 'error')
            } finally {
              setBusy(false)
            }
          }}
        >
          Save policy
        </Button>
      </div>
      {versions && <VersionsModal kind="policy" onClose={() => setVersions(false)} onChange={reload} />}
    </>
  )
}
