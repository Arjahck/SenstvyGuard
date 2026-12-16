import { useState } from 'react'

import { AccessToken24Icon, Copy12Icon } from '@oxide/design-system/icons/react'
import { Badge, Button } from '@oxide/design-system/ui'

import { api, ApiError, type ApiKey } from '../api'
import { fmtTime, Properties, useLoad } from '../components/bits'
import { SelectField, TextField } from '../components/fields'
import { SideModal } from '../components/SideModal'
import { useToast } from '../components/Toast'
import { EmptyMessage } from '../vendor/oxide/EmptyMessage'
import { PageHeader, PageTitle } from '../vendor/oxide/PageHeader'
import { Table } from '../vendor/oxide/Table'

// API keys for tools that read the decision log (a SIEM, a data pipeline): src/gateway/admin_app.py, /api/v1/decisions.

const status = (k: ApiKey) =>
  k.revoked_at ? 'revoked' : k.expires_at !== null && k.expires_at * 1000 < Date.now() ? 'expired' : 'active'
const fmtDay = (ts: number) => new Date(ts * 1000).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' })

export function KeysPage() {
  const { data, reload } = useLoad<{ keys: ApiKey[] }>('/keys')
  const [creating, setCreating] = useState(false)
  const toast = useToast()
  const base = `${window.location.origin}/api/v1/decisions`
  return (
    <>
      <PageHeader>
        <PageTitle icon={<AccessToken24Icon />}>API keys</PageTitle>
        <Button size="sm" onClick={() => setCreating(true)}>
          Create key
        </Button>
      </PageHeader>
      <p className="text-sans-md text-secondary -mt-10 mb-6">
        Keys for tools that read the decision log, such as a SIEM. A key can only read decisions (actions, layers, entry IDs, scores and policy
        steps), never request text, evidence or settings. Revoke a key to cut its access at once.
      </p>
      {data && data.keys.length === 0 ? (
        <div className="flex justify-center py-16">
          <EmptyMessage
            icon={<AccessToken24Icon />}
            title="No API keys"
            body="Create one for your SIEM to pull decisions."
            buttonText="Create key"
            onClick={() => setCreating(true)}
          />
        </div>
      ) : (
        <Table>
          <Table.Header>
            <Table.HeaderRow>
              {['name', 'key', 'access', 'created', 'last used', 'expires', 'status', ''].map((h) => (
                <Table.HeadCell key={h}>{h}</Table.HeadCell>
              ))}
            </Table.HeaderRow>
          </Table.Header>
          <Table.Body>
            {data?.keys.map((k) => {
              const s = status(k)
              return (
                <Table.Row key={k.id}>
                  <Table.Cell>{k.name}</Table.Cell>
                  <Table.Cell className="font-mono text-[12px]">{k.prefix}…</Table.Cell>
                  <Table.Cell className="font-mono text-[12px]">{k.scopes.join(', ')}</Table.Cell>
                  <Table.Cell className="text-secondary">{fmtDay(k.created_at)}</Table.Cell>
                  <Table.Cell className="text-secondary">{k.last_used_at ? fmtTime(k.last_used_at) : 'never'}</Table.Cell>
                  <Table.Cell className="text-secondary">{k.expires_at ? fmtDay(k.expires_at) : 'never'}</Table.Cell>
                  <Table.Cell>
                    <Badge color={s === 'active' ? 'default' : s === 'revoked' ? 'destructive' : 'notice'}>{s}</Badge>
                  </Table.Cell>
                  <Table.Cell>
                    {s === 'active' && (
                      <Button
                        size="sm"
                        variant="danger"
                        onClick={async () => {
                          if (!window.confirm(`Revoke "${k.name}"? Tools using it lose access immediately.`)) return
                          await api(`/keys/${k.id}`, { method: 'DELETE' })
                          toast(`${k.name} revoked`)
                          reload()
                        }}
                      >
                        Revoke
                      </Button>
                    )}
                  </Table.Cell>
                </Table.Row>
              )
            })}
          </Table.Body>
        </Table>
      )}
      <h2 className="text-sans-lg text-raise mt-10 mb-3">Reading decisions</h2>
      <Properties
        rows={[
          ['endpoint', <span className="font-mono text-[12px]">GET {base}</span>],
          ['auth', <span className="font-mono text-[12px]">Authorization: Bearer sgk_…</span>],
          ['order', 'Oldest first. Each response has next_after: send it back as ?after= to get only newer decisions.'],
          ['filters', <span className="font-mono text-[12px]">action, channel, layer, flagged=true, since=&lt;unix time&gt;, limit (≤ 1000)</span>],
          ['one decision', <span className="font-mono text-[12px]">GET {base}/&lt;id&gt;</span>],
        ]}
      />
      {creating && <CreateKey base={base} onClose={() => setCreating(false)} onCreated={reload} />}
    </>
  )
}

const EXPIRY = [
  { value: '90', label: '90 days' },
  { value: '30', label: '30 days' },
  { value: '365', label: '1 year' },
  { value: 'never', label: 'never' },
]

function CreateKey({ base, onClose, onCreated }: { base: string; onClose: () => void; onCreated: () => void }) {
  const [name, setName] = useState('')
  const [expiry, setExpiry] = useState('90')
  const [secret, setSecret] = useState<string | null>(null)
  const toast = useToast()
  const copy = async (text: string) => {
    await navigator.clipboard.writeText(text)
    toast('Copied')
  }
  const curl = secret && `curl -H "Authorization: Bearer ${secret}" \\\n  "${base}?after=0&limit=100"`
  return (
    <SideModal
      title={secret ? 'Key created' : 'Create API key'}
      subtitle={secret ? 'Copy the key now: it is shown only once.' : 'Read-only access to the decision log.'}
      onClose={onClose}
      footer={
        secret ? (
          <Button size="sm" onClick={onClose}>
            Done
          </Button>
        ) : (
          <>
            <Button variant="secondary" size="sm" onClick={onClose}>
              Cancel
            </Button>
            <Button
              size="sm"
              onClick={async () => {
                try {
                  const r = await api<{ secret: string }>('/keys', {
                    method: 'POST',
                    body: { name, expires_days: expiry === 'never' ? null : Number(expiry) },
                  })
                  setSecret(r.secret)
                  onCreated()
                } catch (err) {
                  toast(err instanceof ApiError ? err.message : 'Create failed', 'error')
                }
              }}
            >
              Create
            </Button>
          </>
        )
      }
    >
      {secret ? (
        <>
          <label className="sg-label">API key</label>
          <div className="border-default bg-default mb-2 flex items-center gap-2 rounded-md border px-3 py-2">
            <code className="text-raise grow font-mono text-[12px] break-all">{secret}</code>
            <button className="text-secondary hover:bg-hover rounded-md p-1.5" onClick={() => copy(secret)} aria-label="Copy key">
              <Copy12Icon />
            </button>
          </div>
          <p className="sg-help mb-6">Store it in the SIEM's secret store. SenstvyGuard keeps only a hash: a lost key can't be shown again, only revoked and replaced.</p>
          <label className="sg-label">Try it</label>
          <pre className="border-secondary bg-secondary text-raise overflow-x-auto rounded-md border p-3 font-mono text-[12px]">{curl}</pre>
        </>
      ) : (
        <>
          <TextField label="Name" value={name} onChange={setName} placeholder="e.g. Splunk (SOC)" help="Who uses the key, so you know what to revoke." />
          <SelectField label="Expires" value={expiry} options={EXPIRY} onChange={setExpiry} />
        </>
      )}
    </SideModal>
  )
}
