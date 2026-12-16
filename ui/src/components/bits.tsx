import { useCallback, useEffect, useState, type ReactNode } from 'react'

import { Badge, type BadgeColor } from '@oxide/design-system/ui'

import { api, type Action } from '../api'

const ACTION_COLOR: Record<string, BadgeColor> = { allow: 'default', warn: 'notice', route_safe: 'blue', block: 'destructive' }
export const ActionBadge = ({ action }: { action: Action | string }) => (
  <Badge color={ACTION_COLOR[action] ?? 'neutral'}>{action.replace('_', ' ')}</Badge>
)

const SEV_COLOR: Record<string, BadgeColor> = { potentially_sensitive: 'notice', confidential: 'purple', strictly_confidential: 'destructive' }
const SEV_SHORT: Record<string, string> = { potentially_sensitive: 'sensitive', confidential: 'confidential', strictly_confidential: 'strict' }
export const SeverityBadge = ({ severity }: { severity: string | null }) =>
  severity ? <Badge color={SEV_COLOR[severity] ?? 'neutral'}>{SEV_SHORT[severity] ?? severity}</Badge> : <span className="text-quaternary">–</span>

export function Stat({ label, value, sub }: { label: string; value: ReactNode; sub?: ReactNode }) {
  return (
    <div className="sg-card">
      <div className="text-mono-sm text-secondary">{label}</div>
      <div className="text-sans-2xl text-raise mt-2">{value}</div>
      {sub && <div className="text-sans-sm text-secondary mt-1">{sub}</div>}
    </div>
  )
}

export function Properties({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="border-secondary grid grid-cols-[minmax(8rem,auto)_1fr] overflow-hidden rounded-lg border">
      {rows.map(([k, v], i) => (
        <div key={k} className={'contents ' + (i ? '[&>*]:border-secondary [&>*]:border-t' : '')}>
          <dt className="text-mono-sm text-secondary bg-secondary flex items-center px-3 py-2">{k}</dt>
          <dd className="text-sans-md text-raise flex items-center px-3 py-2">{v}</dd>
        </div>
      ))}
    </dl>
  )
}

export const fmtTime = (ts: number) =>
  new Date(ts * 1000).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' })

/** Load JSON from the admin API, with reload. */
export function useLoad<T>(path: string): { data: T | null; error: string | null; reload: () => void } {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [n, setN] = useState(0)
  useEffect(() => {
    let live = true
    api<T>(path)
      .then((d) => {
        if (live) {
          setData(d)
          setError(null)
        }
      })
      .catch((e) => live && setError(String(e.message ?? e)))
    return () => {
      live = false
    }
  }, [path, n])
  return { data, error, reload: useCallback(() => setN((x) => x + 1), []) }
}
