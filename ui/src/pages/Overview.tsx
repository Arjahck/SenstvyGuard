import { useState, type ReactNode } from 'react'

import { Overview24Icon } from '@oxide/design-system/icons/react'
import { Badge } from '@oxide/design-system/ui'

import { ActionBadge, Properties, Stat, useLoad } from '../components/bits'
import { PageHeader, PageTitle } from '../vendor/oxide/PageHeader'

type Overview = {
  requests: number
  actions: Record<string, number>
  layers: Record<string, number>
  channels: Record<string, number>
  fail_closed: number
  encoder_cleared: number
  encoder_scored: number
  latency_ms: Record<string, number | null>
  top_entries: [string, number][]
  versions: Record<string, number | null>
  health: { ok: boolean; decoders?: Record<string, boolean>; encoder?: boolean; prompt?: string; register_entries?: number }
}
const RANGES = [
  [1, 'Last hour'],
  [24, 'Last 24 hours'],
  [168, 'Last 7 days'],
] as const

const ok = (v: boolean | undefined) => <Badge color={v ? 'default' : 'destructive'}>{v ? 'up' : 'down'}</Badge>

export function OverviewPage() {
  const [hours, setHours] = useState<number>(24)
  const { data: d, error } = useLoad<Overview>(`/overview?hours=${hours}`)
  const pct = (a: number, b: number) => (b ? `${((100 * a) / b).toFixed(1)}%` : '–')
  return (
    <>
      <PageHeader>
        <PageTitle icon={<Overview24Icon />}>Overview</PageTitle>
        <select className="sg-input w-48" value={hours} onChange={(e) => setHours(Number(e.target.value))}>
          {RANGES.map(([h, l]) => (
            <option key={h} value={h}>
              {l}
            </option>
          ))}
        </select>
      </PageHeader>
      {error && <p className="text-destructive">{error}</p>}
      {d && (
        <div className="flex flex-col gap-8">
          <div className="grid grid-cols-2 gap-4 1000:grid-cols-4">
            <Stat label="Requests" value={d.requests} sub={Object.entries(d.channels).map(([k, v]) => `${k} ${v}`).join(' · ') || 'no traffic yet'} />
            <Stat label="Routed or blocked" value={(d.actions.route_safe ?? 0) + (d.actions.block ?? 0)} sub={`${d.actions.route_safe ?? 0} routed · ${d.actions.block ?? 0} blocked`} />
            <Stat label="Encoder cleared" value={pct(d.encoder_cleared, d.encoder_scored)} sub={`${d.encoder_cleared} of ${d.encoder_scored} scored`} />
            <Stat label="Fail-closed" value={d.fail_closed} sub="service or decoder unavailable" />
          </div>
          <div className="grid grid-cols-1 gap-6 1000:grid-cols-2">
            <div>
              <h2 className="text-mono-sm text-secondary mb-3">Actions</h2>
              <Properties
                rows={(['allow', 'warn', 'route_safe', 'block'] as const).map((a) => [a.replace('_', ' '), <span className="flex items-center gap-3"><ActionBadge action={a} />{d.actions[a] ?? 0}</span>])}
              />
              <h2 className="text-mono-sm text-secondary mt-6 mb-3">Deciding layer</h2>
              <Properties rows={Object.entries(d.layers).map(([k, v]) => [k, v])} />
            </div>
            <div>
              <h2 className="text-mono-sm text-secondary mb-3">Service</h2>
              <Properties
                rows={[
                  ['decide app', ok(d.health.ok)],
                  ...Object.entries(d.health.decoders ?? {}).map(([k, v]) => [`decoder ${k}`, ok(v)] as [string, ReactNode]),
                  ['encoder', !d.health.ok ? '–' : d.health.encoder ? ok(true) : <Badge color="notice">not loaded: all to decoder</Badge>],
                  ['prompt', d.health.prompt ?? '–'],
                  ['register / policy / agents', `v${d.versions.register ?? '–'} · v${d.versions.policy ?? '–'} · v${d.versions.agents ?? '–'}`],
                  ['latency p50 / p95', `${d.latency_ms.total_p50 ?? '–'} / ${d.latency_ms.total_p95 ?? '–'} ms (decoder ${d.latency_ms.decoder_p50 ?? '–'} / ${d.latency_ms.decoder_p95 ?? '–'})`],
                ]}
              />
              <h2 className="text-mono-sm text-secondary mt-6 mb-3">Most matched entries</h2>
              {d.top_entries.length ? (
                <Properties rows={d.top_entries.map(([k, v]) => [k, `${v} request${v === 1 ? "" : "s"}`])} />
              ) : (
                <p className="text-sans-md text-secondary">No entry matched in this period.</p>
              )}
            </div>
          </div>
        </div>
      )}
    </>
  )
}
