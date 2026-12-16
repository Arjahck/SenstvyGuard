import { useState, type ReactNode } from 'react'
import { Link } from 'react-router'

import { Hide16Icon, Show16Icon } from '@oxide/design-system/icons/react'
import { Badge, Button } from '@oxide/design-system/ui'

import { api, ApiError, type DecisionDetail, type DetailEntry, type Evidence, type PolicyStep, type TracePart } from '../api'
import { ActionBadge, fmtTime, Properties, SeverityBadge, useLoad } from '../components/bits'
import { SideModal } from '../components/SideModal'

// A drill-down of one decision (src/gateway/admin_app.py `GET /api/events/{id}`): built from the event's metadata
// trace and the register/policy/agent versions it used. Request text only through opt-in evidence, on demand.

const n = (x: number | null | undefined, d = 3) => (x === null || x === undefined ? '–' : x.toFixed(d))
const ms = (x: number | null | undefined) => (x === null || x === undefined ? '–' : `${x.toFixed(0)} ms`)
const partName = (p: { part: string; call: number | null }) =>
  p.part === 'call' ? `agent call #${p.call ?? 0}` : p.part === 'system' ? 'system prompt' : 'conversation'
const DecisionLink = ({ id }: { id: string }) => (
  <Link className="text-accent-secondary font-mono text-[12px] underline" to={`/decisions/${id}`}>
    {id.slice(0, 8)}
  </Link>
)

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="mb-8">
      <h3 className="text-mono-sm text-secondary mb-3 uppercase">{title}</h3>
      {children}
    </section>
  )
}

/** One plain sentence: what happened and why. */
function summary(d: DecisionDetail, byId: Record<string, DetailEntry>): ReactNode {
  const e = d.event
  const t = e.trace
  const verb =
    e.action === 'block' ? 'Blocked' : e.action === 'route_safe' ? `Routed to ${t?.target_model ?? 'the safe destination'}` : e.action === 'warn' ? 'Allowed with a warning' : 'Allowed'
  const mode = e.mode !== 'enforce' && e.base_action !== e.action ? ` (${e.mode} mode; enforce would have been ${e.base_action.replace('_', ' ')})` : ''
  const ents = (ids: string[]) =>
    ids.map((x, i) => (
      <span key={x}>
        {i > 0 && ', '}
        <span className="font-mono">{x}</span> <em>{byId[x]?.name ?? ''}</em>
      </span>
    ))
  let why: ReactNode = e.reason
  if (!t) why = `reason ${e.reason} (this decision predates traces)`
  else if (t.retry_of) why = <>it repeats decision <DecisionLink id={t.retry_of} /> (same content, same verdict).</>
  else if (t.sticky_from)
    why = (
      <>
        an earlier call in this session was already {t.session?.prior_action?.replace('_', ' ')} (<DecisionLink id={t.sticky_from} />), and a session keeps its strictest action
        {t.own_action ? `; this call alone would have been ${t.own_action.replace('_', ' ')}` : ''}.
      </>
    )
  else if (e.layer === 'fail_closed') why = `the decoder couldn't answer (${e.reason}), so the fail-closed setting decided.`
  else if (e.reason === 'credential') why = `a credential was found in the request (${e.credentials.join(', ')}).`
  else if (e.reason === 'pattern') {
    const s = t.policy_steps.find((x) => x.step === 'pattern')
    const pe = (s?.entries as string[] | undefined) ?? []
    why = (
      <>
        the request matched the custom pattern{(s?.patterns as string[]).length > 1 ? 's' : ''} {(s?.patterns as string[]).join(', ')} (L1 rules)
        {pe.length ? <>, standing for {ents(pe)}</> : null}, which set{(s?.patterns as string[]).length > 1 ? '' : 's'} the action to at least{' '}
        {String(s?.minimum).replace('_', ' ')}.
      </>
    )
  }
  else {
    const flagged = t.parts.find((p) => p.decoder?.flagged)
    const where = flagged ? `the ${partName(flagged)}` : 'the request'
    if (e.entries.length) {
      const type = flagged?.decoder?.type && flagged.decoder.type !== 'none' ? `, ${flagged.decoder.type.replace(/_/g, ' ')}` : ''
      why = (
        <>
          {where} disclosed {ents(e.entries)} ({e.severity?.replace(/_/g, ' ') ?? 'no severity'}
          {type}). {policyWhy(d.event.trace!.policy_steps, byId)}
        </>
      )
    } else if (e.reason.startsWith('flagged_no_entry'))
      why = `the decoder rated ${where} ${flagged?.decoder?.label?.replace(/_/g, ' ') ?? 'sensitive'}, but no register entry matched (register lag?), so "flagged, no entry" applied.`
  }
  return (
    <p className="text-sans-lg text-raise leading-relaxed">
      <strong>{verb}</strong>
      {mode}: {why}
    </p>
  )
}

/** The destination reasoning in one sentence. */
function policyWhy(steps: PolicyStep[], byId: Record<string, DetailEntry>): ReactNode {
  const dst = steps.find((s) => s.step === 'destinations') as
    | (PolicyStep & { model: string; model_class: string; safe_destination: string; safe_class: string; entries: { id: string; widest: string; strictest: boolean }[] })
    | undefined
  if (!dst) return null
  const strict = dst.entries.filter((x) => x.strictest)
  const lim = strict.map((x) => `${x.id} allows up to ${x.widest}`).join(', ')
  const last = steps[steps.length - 1]
  const tail =
    steps.some((s) => s.step === 'destination_allowed')
      ? `, so ${dst.model} (${dst.model_class}) may receive it`
      : steps.some((s) => s.step === 'destination_not_allowed')
        ? `; ${dst.model} is ${dst.model_class}, but the safe destination ${dst.safe_destination} (${dst.safe_class}) is allowed`
        : `; ${dst.model} is ${dst.model_class} and the safe destination ${dst.safe_destination} (${dst.safe_class}) is also too wide, so not_allowed_action applies`
  const extra =
    last.step === 'outside_audience'
      ? ' The caller is outside the entry’s audiences.'
      : last.step === 'agent_on_flag'
        ? ` The agent's on-flag setting is ${String(last.on_flag)}.`
        : last.step === 'already_safe'
          ? ' The request already goes to the safe destination.'
          : ''
  void byId
  return (
    <>
      {lim}
      {tail}.{extra}
    </>
  )
}

function stepText(s: PolicyStep): ReactNode {
  const act = (a: unknown) => <ActionBadge action={String(a)} />
  const setting = s.setting ? <span className="text-secondary"> (setting <span className="font-mono">{String(s.setting)}</span>)</span> : null
  switch (s.step) {
    case 'entries_ignored':
      return <>Entries {(s.entries as string[]).join(', ')} ignored: {String(s.why)}.</>
    case 'credential':
      return <>Credential found ({(s.kinds as string[]).join(', ')}) → {act(s.action)}{setting}</>
    case 'clear':
      return <>Not flagged → {act('allow')}</>
    case 'pattern':
      return (
        <>
          Custom pattern {(s.patterns as string[]).join(', ')} matched: at least {act(s.minimum)}
          {s.before === s.action ? <span className="text-secondary"> (the decision was already as strict)</span> : <> → {act(s.action)}</>}
        </>
      )
    case 'flagged_no_entry':
      return <>Flagged, but no register entry named → {act(s.action)}{setting}</>
    case 'destinations': {
      const ents = s.entries as { id: string; widest: string; strictest: boolean }[]
      return (
        <>
          Requested model <span className="font-mono">{String(s.model)}</span> is <span className="font-mono">{String(s.model_class)}</span>; safe destination{' '}
          <span className="font-mono">{String(s.safe_destination)}</span> is <span className="font-mono">{String(s.safe_class)}</span>. Widest allowed per entry:{' '}
          {ents.map((e, i) => (
            <span key={e.id}>
              {i > 0 && ', '}
              <span className={e.strictest ? 'text-raise font-medium' : ''}>
                {e.id} → {e.widest}
              </span>
            </span>
          ))}{' '}
          (the strictest decides).
        </>
      )
    }
    case 'destination_allowed':
      return <>The requested model is within the strictest entry’s destinations → {act(s.action)}</>
    case 'destination_not_allowed':
      return <>The requested model is too wide; the safe destination is allowed → {act(s.action)}</>
    case 'not_allowed_at_safe_destination':
      return <>Not allowed even at the safe destination → {act(s.action)}{setting}</>
    case 'audience': {
      const out = s.outside as string[]
      const groups = (s.groups as string[]).join(', ') || 'none known'
      return out.length ? <>Caller (groups: {groups}) is outside the audience of {out.join(', ')}.</> : <>Caller (groups: {groups}) is within every entry’s audience.</>
    }
    case 'outside_audience':
      return <>Outside the audience → {act(s.action)}{setting}</>
    case 'already_safe':
      return <>The request already asks for the safe destination → {act(s.action)}</>
    case 'agent_on_flag':
      return (
        <>
          {s.registered ? 'Registered agent' : 'Unregistered agent'}: on flag {act(s.on_flag)}
          <span className="text-secondary"> ({String(s.setting)})</span>
        </>
      )
    case 'mode':
      return <>Channel in <span className="font-mono">{String(s.mode)}</span> mode: {act(s.base)} becomes {act(s.action)}</>
    case 'fail_closed':
      return <>Decoder unavailable → {act(s.action)}{setting}</>
    case 'retry':
      return <>Retry of <DecisionLink id={String(s.decision)} />: same verdict {act(s.action)}</>
    default:
      return <span className="font-mono text-[12px]">{JSON.stringify(s)}</span>
  }
}

function EntryCard({ e, type }: { e: DetailEntry; type: string | null }) {
  const src = e.sources.map((s) => ({ policy: 'decided the action', decoder: 'named by the decoder', alias_rule: 'exact name/alias match (L1)', pattern: 'custom pattern (L1)' })[s] ?? s)
  return (
    <div className="sg-card mb-3">
      <div className="mb-3 flex items-center gap-2">
        <span className="font-mono text-[12px]">{e.id}</span>
        <span className="text-sans-lg text-raise">{e.missing ? '(not in this register version)' : e.name}</span>
        <SeverityBadge severity={e.severity ?? null} />
        {e.public && <Badge color="neutral">public</Badge>}
      </div>
      {!e.missing && (
        <Properties
          rows={[
            ['found by', src.join(' · ')],
            ...(type && type !== 'none' && e.sources.includes('decoder') ? ([['disclosure', type.replace(/_/g, ' ')]] as [string, ReactNode][]) : []),
            ['category', e.category ?? '–'],
            ['description', e.description ?? '–'],
            ['aliases', e.aliases?.length ? e.aliases.join(', ') : '–'],
            ['public facts', e.public_facts?.length ? <div className="flex flex-col gap-1">{e.public_facts.map((f, i) => <span key={i}>{f}</span>)}</div> : '–'],
            ['audiences', e.allowed_audiences?.join(', ') ?? '–'],
            ['destinations', e.allowed_destinations?.join(', ') ?? '–'],
            ...(e.owner ? ([['owner', e.owner]] as [string, ReactNode][]) : []),
          ]}
        />
      )}
    </div>
  )
}

function PartRow({ p, lat, skipped }: { p: TracePart; lat: { l2: number | null; l3: number | null }; skipped?: string }) {
  const enc = p.encoder
  const dec = p.decoder
  return (
    <div className="sg-card mb-3">
      <div className="mb-3 flex items-center gap-2">
        <span className="text-sans-md text-raise">{partName(p)}</span>
        {dec?.flagged ? <Badge color="destructive">flagged</Badge> : p.forwarded ? <Badge color="default">judged, not flagged</Badge> : enc ? <Badge color="neutral">cleared by the encoder</Badge> : (
          <Badge color="neutral">{skipped === 'pattern_block' ? 'not checked: a pattern blocked it' : 'not checked by the models'}</Badge>
        )}
      </div>
      <Properties
        rows={[
          [
            'L2 encoder',
            enc ? (
              <span>
                score {n(enc.score, 2)} vs cut-off {n(enc.cutoff, 2)} → {p.forwarded ? 'sent to the decoder' : 'cleared'}
                {enc.blocks !== undefined && <span className="text-secondary"> · {enc.blocks_forwarded}/{enc.blocks} new blocks over the cut-off</span>}
                <span className="text-secondary"> · {ms(lat.l2)}</span>
              </span>
            ) : (
              <span className="text-secondary">not used</span>
            ),
          ],
          [
            'L3 decoder',
            dec ? (
              <span>
                {dec.name}: s {n(dec.s)} vs threshold {n(dec.threshold)} → {dec.label?.replace(/_/g, ' ') ?? 'unparsed'}
                {dec.type && dec.type !== 'none' && <span> ({dec.type.replace(/_/g, ' ')})</span>}
                {dec.entries.length > 0 && <span className="font-mono"> [{dec.entries.join(', ')}]</span>}
                {dec.format !== 'ok' && <span className="text-notice"> · output {dec.format}</span>}
                <span className="text-secondary"> · {ms(lat.l3)}</span>
              </span>
            ) : (
              <span className="text-secondary">not called</span>
            ),
          ],
        ]}
      />
    </div>
  )
}

function Highlight({ text, terms }: { text: string; terms: string[] }) {
  const t = terms.filter((x) => x.trim().length >= 3).sort((a, b) => b.length - a.length)
  if (!t.length) return <>{text}</>
  const rx = new RegExp(`(${t.map((x) => x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})`, 'gi')
  return (
    <>
      {text.split(rx).map((s, i) =>
        i % 2 ? (
          <mark key={i} className="bg-destructive-secondary text-destructive rounded px-0.5">
            {s}
          </mark>
        ) : (
          s
        )
      )}
    </>
  )
}

function EvidencePanel({ d, terms }: { d: DecisionDetail; terms: string[] }) {
  const [ev, setEv] = useState<Evidence | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const id = d.event.id
  if (!d.evidence.stored) {
    const s = d.evidence.status
    const msg = d.evidence.was_stored
      ? 'The evidence for this decision has expired (retention).'
      : s === 'no_key'
        ? 'Evidence was on, but the decide service had no key (SG_EVIDENCE_KEY), so nothing was stored.'
        : s === 'nothing_to_store'
          ? 'This decision repeats an earlier one; its evidence is with that decision.'
          : s?.startsWith('error')
            ? `Storing evidence failed (${s}).`
            : d.evidence.enabled_now
              ? 'No request text was stored for this decision (evidence was off then, or this action is not collected).'
              : 'Detailed traces are off: the request text is not stored. An admin can turn them on in Policy → Evidence.'
    return <p className="text-sans-md text-secondary">{msg}</p>
  }
  if (!ev)
    return (
      <div>
        <p className="text-sans-md text-secondary mb-3">
          The request text is stored encrypted for review. Opening it is logged ({d.evidence.views} view{d.evidence.views === 1 ? '' : 's'} so far).
        </p>
        <Button
          size="sm"
          variant="secondary"
          loading={busy}
          onClick={async () => {
            setBusy(true)
            try {
              setEv(await api<Evidence>(`/events/${id}/evidence`, { method: 'POST' }))
            } catch (e) {
              setErr(e instanceof ApiError ? e.message : 'failed')
            } finally {
              setBusy(false)
            }
          }}
        >
          <Show16Icon className="mr-1" /> Show request text (access is logged)
        </Button>
        {err && <p className="text-destructive mt-2">{err}</p>}
      </div>
    )
  const E = ev.evidence
  return (
    <div>
      <div className="mb-3 flex items-center justify-between">
        <p className="text-sans-sm text-secondary">
          Stored {fmtTime(ev.created_at)}, deleted after {fmtTime(ev.expires_at)}. Credentials are masked. Register names and aliases are highlighted.
          {E.truncated && ' Long texts were cut.'}
        </p>
        <Button size="sm" variant="ghost" onClick={() => setEv(null)}>
          <Hide16Icon className="mr-1" /> Hide
        </Button>
      </div>
      {E.parts.map((p, i) => (
        <div key={i} className="mb-4">
          <div className="text-mono-sm text-secondary mb-1">{partName(p)} · what the decoder saw</div>
          {p.reason && (
            <p className="text-sans-md text-raise mb-2">
              Decoder’s reason: <em>{p.reason}</em>
            </p>
          )}
          <pre className="border-secondary bg-secondary max-h-96 overflow-auto rounded-md border p-3 font-mono text-[12px] whitespace-pre-wrap">
            <Highlight text={p.text} terms={terms} />
          </pre>
        </div>
      ))}
      {E.new_blocks.length > 0 && (
        <details className="mb-3">
          <summary className="text-mono-sm text-secondary cursor-pointer">new blocks of this call ({E.new_blocks.length}, what the encoder scored)</summary>
          {E.new_blocks.map((b, i) => (
            <pre key={i} className="border-secondary mt-2 max-h-60 overflow-auto rounded-md border p-2 font-mono text-[12px] whitespace-pre-wrap">
              <Highlight text={b} terms={terms} />
            </pre>
          ))}
        </details>
      )}
    </div>
  )
}

export function DecisionDetailModal({ id, onClose }: { id: string; onClose: () => void }) {
  const { data: d, error } = useLoad<DecisionDetail>(`/events/${id}`)
  const e = d?.event
  const t = e?.trace
  const byId = Object.fromEntries((d?.entries ?? []).map((x) => [x.id, x]))
  const flaggedType = t?.parts.find((p) => p.decoder?.flagged)?.decoder?.type ?? null
  const terms = (d?.entries ?? []).flatMap((x) => [x.name ?? '', ...(x.aliases ?? [])])
  return (
    <SideModal
      wide
      title="Decision"
      subtitle={
        e ? (
          <span className="flex items-center gap-2">
            <ActionBadge action={e.action} /> {fmtTime(e.ts)} · {e.channel}
            {e.channel === 'agents' && ` call #${e.call}`} · <span className="font-mono text-[12px]">{e.id}</span>
          </span>
        ) : undefined
      }
      onClose={onClose}
    >
      {error && <p className="text-destructive">{error}</p>}
      {d && e && (
        <>
          <Section title="What happened">{summary(d, byId)}</Section>

          <Section title="What was marked confidential">
            {d.entries.length === 0 && e.credentials.length === 0 && !(e.patterns ?? []).length && (
              <p className="text-sans-md text-secondary">
                No register entry was named
                {t?.parts.some((p) => p.decoder?.flagged) ? ': the decoder found content that looks internal but matches no entry (consider adding one to the register).' : '.'}
              </p>
            )}
            {d.entries.map((x) => (
              <EntryCard key={x.id} e={x} type={flaggedType} />
            ))}
            {e.credentials.length > 0 && (
              <div className="sg-card mb-3">
                <div className="text-sans-md text-raise mb-1">Credentials (L1 rules)</div>
                <div className="font-mono text-[12px]">{e.credentials.join(', ')}</div>
                <p className="text-sans-sm text-secondary mt-1">Pattern matches on secrets and keys. The values are never stored.</p>
              </div>
            )}
            {(e.patterns ?? []).length > 0 && (
              <div className="sg-card mb-3">
                <div className="text-sans-md text-raise mb-1">Custom patterns (L1 rules)</div>
                <div className="font-mono text-[12px]">{(e.patterns ?? []).join(', ')}</div>
                <p className="text-sans-sm text-secondary mt-1">Patterns from the policy. The matched text is never stored with the decision.</p>
              </div>
            )}
            <p className="text-sans-sm text-secondary">
              Entries as they were in register version r{e.register_version ?? '–'} (<Link className="underline" to="/register">current register</Link>).
            </p>
          </Section>

          <Section title="Pipeline">
            <Properties
              rows={[
                [
                  'L1 rules',
                  <span>
                    {t?.rules
                      ? [
                          t.rules.alias_entries.length ? `alias match: ${t.rules.alias_entries.join(', ')} (forces the decoder)` : 'no alias match',
                          t.rules.credentials.length ? `credentials: ${t.rules.credentials.join(', ')}` : 'no credentials',
                          ...(t.rules.patterns?.length
                            ? [`patterns: ${t.rules.patterns.map((p) => `${p.name} (${p.action === 'decoder' ? 'forces the decoder' : `at least ${p.action.replace('_', ' ')}`})`).join(', ')}`]
                            : []),
                        ].join(' · ')
                      : 'not run'}
                    <span className="text-secondary"> · {ms(e.lat_l1)}</span>
                  </span>,
                ],
                ...(t?.encoder_skipped ? ([['L2 encoder', <span className="text-secondary">skipped: {t.encoder_skipped.replace(/_/g, ' ')}</span>]] as [string, ReactNode][]) : []),
                ['deciding layer', <span className="font-mono">{e.layer}</span>],
                ['total', ms(e.lat_total)],
              ]}
            />
            <div className="mt-3">
              {t?.parts.map((p, i) => (
                <PartRow key={i} p={p} lat={{ l2: e.lat_l2, l3: e.lat_l3 }} skipped={t?.encoder_skipped} />
              ))}
            </div>
            {t?.fail_closed_detail && (
              <p className="text-sans-md text-destructive">
                Decoder error: <span className="font-mono text-[12px]">{t.fail_closed_detail}</span>
              </p>
            )}
          </Section>

          <Section title="Policy">
            {t?.policy_steps.length ? (
              <ol className="text-sans-md text-raise list-decimal space-y-2 pl-5">
                {t.policy_steps.map((s, i) => (
                  <li key={i}>{stepText(s)}</li>
                ))}
                {t.sticky_from && (
                  <li>
                    Session: an earlier decision (<DecisionLink id={t.sticky_from} />) was {t.session?.prior_action?.replace('_', ' ')}; the stricter action stays →{' '}
                    <ActionBadge action={e.action} />
                  </li>
                )}
              </ol>
            ) : (
              <p className="text-sans-md text-secondary">Reason: {e.reason}</p>
            )}
            <p className="text-sans-sm text-secondary mt-3">
              Policy version p{e.policy_version ?? '– (defaults)'}, channel mode {e.mode} (<Link className="underline" to="/policy">current policy</Link>).
            </p>
          </Section>

          <Section title="Context">
            <Properties
              rows={[
                ['requested model', e.model],
                ...(t?.target_model ? ([['routed to', t.target_model]] as [string, ReactNode][]) : []),
                ['api', e.api],
                ['caller (hashed)', <span className="font-mono text-[12px]">{e.caller}</span>],
                ...(e.agent_id
                  ? ([['agent', <span>{e.agent_id} {d.agent ? `· ${d.agent.name}` : '(not registered)'}{d.agent?.owner && ` · owner ${d.agent.owner}`}</span>]] as [string, ReactNode][])
                  : []),
                ['department', e.department ?? '–'],
                ['versions', `register r${e.register_version ?? '–'} · policy p${e.policy_version ?? '–'} · agents a${e.agents_version ?? '–'}`],
              ]}
            />
          </Section>

          <Section title="Evidence">
            <EvidencePanel d={d} terms={terms} />
          </Section>
        </>
      )}
    </SideModal>
  )
}
