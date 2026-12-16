import { useEffect, useState } from 'react'
import { useNavigate, useParams } from 'react-router'

import { Logs24Icon, NextArrow12Icon } from '@oxide/design-system/icons/react'
import { Button, Checkbox } from '@oxide/design-system/ui'

import { api, type DecisionEvent } from '../api'
import { ActionBadge, fmtTime, SeverityBadge } from '../components/bits'
import { EmptyMessage } from '../vendor/oxide/EmptyMessage'
import { PageHeader, PageTitle } from '../vendor/oxide/PageHeader'
import { Table } from '../vendor/oxide/Table'
import { DecisionDetailModal } from './DecisionDetail'

const PAGE = 50
const fmt = (x: number | null, d = 2) => (x === null ? '–' : x.toFixed(d))
/** Anything but a plain allow: also a decision an audit/warn mode let through. */
const isFlagged = (e: DecisionEvent) => e.action !== 'allow' || e.base_action !== 'allow'

export function DecisionsPage() {
  const { id } = useParams()
  const navigate = useNavigate()
  const [filters, setFilters] = useState({ action: '', channel: '', layer: '' })
  const [flagged, setFlagged] = useState(false)
  const [rows, setRows] = useState<DecisionEvent[]>([])
  const [more, setMore] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const q = (offset: number) =>
    `/events?limit=${PAGE}&offset=${offset}` +
    Object.entries(filters).map(([k, v]) => (v ? `&${k}=${v}` : '')).join('') +
    (flagged ? '&flagged=true' : '')
  useEffect(() => {
    api<{ events: DecisionEvent[] }>(q(0))
      .then((d) => {
        setRows(d.events)
        setMore(d.events.length === PAGE)
      })
      .catch((e) => setError(e.message))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filters, flagged])
  const sel = (k: keyof typeof filters, opts: string[]) => (
    <select className="sg-input w-40" value={filters[k]} onChange={(e) => setFilters({ ...filters, [k]: e.target.value })}>
      <option value="">all {k}s</option>
      {opts.map((o) => (
        <option key={o}>{o}</option>
      ))}
    </select>
  )
  return (
    <>
      <PageHeader>
        <PageTitle icon={<Logs24Icon />}>Decisions</PageTitle>
        <div className="flex items-center gap-2">
          <Checkbox checked={flagged} onChange={(e) => setFlagged(e.target.checked)}>
            <span className="text-sans-md whitespace-nowrap">flagged only</span>
          </Checkbox>
          {sel('action', ['allow', 'warn', 'route_safe', 'block'])}
          {sel('channel', ['chat', 'agents'])}
          {sel('layer', ['L1', 'L2', 'L3', 'L4', 'session', 'fail_closed'])}
        </div>
      </PageHeader>
      <p className="text-sans-md text-secondary -mt-10 mb-6">
        One event per request: IDs, labels, scores, latency and the steps that led to the action. Click a flagged decision for the full record.
        Request text is stored only when detailed traces are on (Policy → Evidence).
      </p>
      {error && <p className="text-destructive">{error}</p>}
      {rows.length === 0 && !error ? (
        <div className="flex justify-center py-16">
          <EmptyMessage icon={<Logs24Icon />} title="No decisions yet" body="Requests through the gateway appear here." />
        </div>
      ) : (
        <Table>
          <Table.Header>
            <Table.HeaderRow>
              {['', 'time', 'channel', 'action', 'layer', 'reason', 'entries', 'severity', 'decoder s', 'encoder', 'ms', 'model', 'caller', 'versions'].map((h) => (
                <Table.HeadCell key={h}>{h}</Table.HeadCell>
              ))}
            </Table.HeaderRow>
          </Table.Header>
          <Table.Body>
            {rows.map((e) => (
              <Table.Row
                key={e.id}
                className={isFlagged(e) ? 'hover:bg-hover cursor-pointer' : ''}
                onClick={isFlagged(e) ? () => navigate(`/decisions/${e.id}`) : undefined}
                title={isFlagged(e) ? 'Show what happened' : undefined}
              >
                <Table.Cell className="w-8">{isFlagged(e) && <NextArrow12Icon className="text-secondary" />}</Table.Cell>
                <Table.Cell className="whitespace-nowrap">{fmtTime(e.ts)}</Table.Cell>
                <Table.Cell>
                  {e.channel}
                  {e.channel === 'agents' && <span className="text-secondary ml-1">#{e.call}</span>}
                </Table.Cell>
                <Table.Cell>
                  <ActionBadge action={e.action} />
                  {e.mode !== 'enforce' && <span className="text-secondary ml-2 text-[11px]">({e.mode}: {e.base_action})</span>}
                </Table.Cell>
                <Table.Cell className="font-mono text-[12px]">{e.layer}</Table.Cell>
                <Table.Cell className="text-secondary max-w-[16rem] truncate" title={e.reason}>{e.reason}</Table.Cell>
                <Table.Cell className="font-mono text-[12px]">{[...e.entries, ...e.credentials.map((c) => `key:${c}`)].join(', ') || '–'}</Table.Cell>
                <Table.Cell><SeverityBadge severity={e.severity} /></Table.Cell>
                <Table.Cell className="font-mono text-[12px]">{fmt(e.s_dec, 3)}</Table.Cell>
                <Table.Cell className="font-mono text-[12px]">{fmt(e.s_enc)}</Table.Cell>
                <Table.Cell className="font-mono text-[12px]">{fmt(e.lat_total, 0)}</Table.Cell>
                <Table.Cell>{e.model}</Table.Cell>
                <Table.Cell className="font-mono text-[12px]">{e.agent_id ?? e.caller}</Table.Cell>
                <Table.Cell className="text-secondary whitespace-nowrap text-[12px]">
                  p{e.policy_version ?? '–'} r{e.register_version ?? '–'}
                </Table.Cell>
              </Table.Row>
            ))}
          </Table.Body>
        </Table>
      )}
      {more && (
        <div className="mt-4 flex justify-center">
          <Button
            variant="secondary"
            size="sm"
            onClick={() =>
              api<{ events: DecisionEvent[] }>(q(rows.length)).then((d) => {
                setRows([...rows, ...d.events])
                setMore(d.events.length === PAGE)
              })
            }
          >
            Load more
          </Button>
        </div>
      )}
      {id && <DecisionDetailModal key={id} id={id} onClose={() => navigate('/decisions')} />}
    </>
  )
}
