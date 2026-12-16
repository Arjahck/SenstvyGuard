import { useState } from 'react'

import { Cpu24Icon } from '@oxide/design-system/icons/react'
import { Badge, Button } from '@oxide/design-system/ui'

import { api, ApiError, type Agent } from '../api'
import { useLoad } from '../components/bits'
import { ListField, SelectField, TextArea, TextField } from '../components/fields'
import { SideModal } from '../components/SideModal'
import { useToast } from '../components/Toast'
import { EmptyMessage } from '../vendor/oxide/EmptyMessage'
import { PageHeader, PageTitle } from '../vendor/oxide/PageHeader'
import { Table } from '../vendor/oxide/Table'
import { VersionsModal } from './Versions'

const BLANK: Agent = { id: '', name: '', tools: [], side_effect_tools: [], on_flag: 'route_safe' }

export function AgentsPage() {
  const { data, reload } = useLoad<{ version: number | null; agents: Agent[] }>('/agents')
  const [edit, setEdit] = useState<Agent | null>(null)
  const [versions, setVersions] = useState(false)
  return (
    <>
      <PageHeader>
        <PageTitle icon={<Cpu24Icon />}>Agents</PageTitle>
        <div className="flex gap-2">
          <Button size="sm" variant="secondary" onClick={() => setVersions(true)}>
            Versions
          </Button>
          <Button size="sm" onClick={() => setEdit({ ...BLANK })}>
            Register agent
          </Button>
        </div>
      </PageHeader>
      <p className="text-sans-md text-secondary -mt-10 mb-6">
        An agent calls the gateway with its own LiteLLM key; the key's metadata <span className="inline-code">sg_agent_id</span> links it here.
        When a run is flagged, agents with side-effect tools are blocked rather than switched to another model.
      </p>
      {data && data.agents.length === 0 ? (
        <div className="flex justify-center py-16">
          <EmptyMessage icon={<Cpu24Icon />} title="No agents registered" body="Unregistered agents follow the policy's default." buttonText="Register agent" onClick={() => setEdit({ ...BLANK })} />
        </div>
      ) : (
        <Table>
          <Table.Header>
            <Table.HeaderRow>
              {['id', 'name', 'owner', 'tools', 'side effects', 'when flagged'].map((h) => (
                <Table.HeadCell key={h}>{h}</Table.HeadCell>
              ))}
            </Table.HeaderRow>
          </Table.Header>
          <Table.Body>
            {data?.agents.map((a) => (
              <Table.Row key={a.id} className="cursor-pointer hover:[&_td>div]:bg-hover" onClick={() => setEdit(a)}>
                <Table.Cell className="font-mono text-[12px]">{a.id}</Table.Cell>
                <Table.Cell>{a.name}</Table.Cell>
                <Table.Cell className="text-secondary">{a.owner ?? '–'}</Table.Cell>
                <Table.Cell className="text-secondary">{a.tools.length}</Table.Cell>
                <Table.Cell className="text-[12px]">{a.side_effect_tools.join(', ') || '–'}</Table.Cell>
                <Table.Cell>
                  <Badge color={a.on_flag === 'block' ? 'destructive' : 'blue'}>{a.on_flag.replace('_', ' ')}</Badge>
                </Table.Cell>
              </Table.Row>
            ))}
          </Table.Body>
        </Table>
      )}
      {edit && <AgentModal agent={edit} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); reload() }} />}
      {versions && <VersionsModal kind="agents" onClose={() => setVersions(false)} onChange={reload} />}
    </>
  )
}

function AgentModal({ agent, onClose, onSaved }: { agent: Agent; onClose: () => void; onSaved: () => void }) {
  const [a, setA] = useState<Agent>(agent)
  const toast = useToast()
  const isNew = !agent.id
  const set = <K extends keyof Agent>(k: K) => (v: Agent[K]) => setA({ ...a, [k]: v })
  return (
    <SideModal
      title={isNew ? 'Register agent' : a.name}
      subtitle="Saving creates a new version of the agent registry."
      onClose={onClose}
      footer={
        <>
          {!isNew && (
            <Button
              variant="danger"
              size="sm"
              className="mr-auto"
              onClick={async () => {
                await api(`/agents/${encodeURIComponent(a.id)}`, { method: 'DELETE' })
                toast(`${a.id} removed`)
                onSaved()
              }}
            >
              Remove
            </Button>
          )}
          <Button variant="secondary" size="sm" onClick={onClose}>
            Cancel
          </Button>
          <Button
            size="sm"
            onClick={async () => {
              try {
                const r = await api<{ version: number }>(`/agents/${encodeURIComponent(a.id)}`, { method: 'PUT', body: a })
                toast(`${a.id} saved · agents v${r.version}`)
                onSaved()
              } catch (err) {
                toast(err instanceof ApiError ? err.message : 'Save failed', 'error')
              }
            }}
          >
            Save
          </Button>
        </>
      }
    >
      <TextField label="Agent ID" value={a.id} onChange={set('id')} help="The value of sg_agent_id in the agent's LiteLLM key metadata." />
      <TextField label="Name" value={a.name} onChange={set('name')} />
      <TextField label="Owner" value={a.owner ?? ''} onChange={(v) => setA({ ...a, owner: v || undefined })} help="The owning department; its groups apply to the agent." />
      <TextArea label="Purpose" value={a.purpose ?? ''} onChange={(v) => setA({ ...a, purpose: v || undefined })} rows={2} />
      <ListField label="Tools" value={a.tools} onChange={set('tools')} />
      <ListField label="Tools with side effects" value={a.side_effect_tools} onChange={set('side_effect_tools')} help="Sending, writing, ordering… A repeated call to one of these after a model switch is blocked." />
      <SelectField label="When a run is flagged" value={a.on_flag} options={['route_safe', 'block'] as const} onChange={set('on_flag')} help="block: for agents with side-effect tools and no tested safe model." />
    </SideModal>
  )
}
