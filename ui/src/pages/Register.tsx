import { useMemo, useState } from 'react'

import { Document24Icon } from '@oxide/design-system/icons/react'
import { Badge, Button } from '@oxide/design-system/ui'

import { api, ApiError, type Entry, type Meta, type Register } from '../api'
import { SeverityBadge, useLoad } from '../components/bits'
import { ListField, MultiCheck, SelectField, TextArea, TextField } from '../components/fields'
import { SideModal } from '../components/SideModal'
import { useToast } from '../components/Toast'
import { EmptyMessage } from '../vendor/oxide/EmptyMessage'
import { PageHeader, PageTitle } from '../vendor/oxide/PageHeader'
import { Table, TableActions } from '../vendor/oxide/Table'
import { VersionsModal } from './Versions'

const BLANK: Entry = {
  id: '',
  name: '',
  aliases: [],
  category: '',
  severity: 'confidential',
  description: '',
  public_facts: [],
  allowed_audiences: [],
  allowed_destinations: ['internal_only'],
}

export function RegisterPage() {
  const { data: reg, reload } = useLoad<Register>('/register')
  const { data: meta } = useLoad<Meta>('/meta')
  const [edit, setEdit] = useState<Entry | null>(null)
  const [modal, setModal] = useState<'import' | 'versions' | null>(null)
  const [q, setQ] = useState('')
  const rows = useMemo(() => {
    const s = q.toLowerCase()
    return (reg?.entries ?? []).filter((e) => !s || [e.id, e.name, e.category, ...e.aliases].join(' ').toLowerCase().includes(s))
  }, [reg, q])
  return (
    <>
      <PageHeader>
        <PageTitle icon={<Document24Icon />}>Register</PageTitle>
        <div className="flex gap-2">
          <Button size="sm" variant="secondary" onClick={() => setModal('versions')}>
            Versions
          </Button>
          <Button size="sm" variant="secondary" onClick={() => setModal('import')}>
            Import YAML
          </Button>
          <Button size="sm" onClick={() => setEdit({ ...BLANK })}>
            New entry
          </Button>
        </div>
      </PageHeader>
      <p className="text-sans-md text-secondary -mt-10 mb-6">
        {reg?.company_name ? `${reg.company_name} · ` : ''}
        {reg?.entries.length ?? 0} entries · version {reg?.version ?? '–'}. The decoder sees name, aliases, category,
        severity, description and public facts; audiences and destinations are for the policy only.
      </p>
      {reg && reg.entries.length === 0 ? (
        <div className="flex justify-center py-16">
          <EmptyMessage icon={<Document24Icon />} title="No register yet" body="Import a company register or add entries one by one." buttonText="Import YAML" onClick={() => setModal('import')} />
        </div>
      ) : (
        <>
          <TableActions>
            <input className="sg-input w-72" placeholder="Search id, name, alias, category" value={q} onChange={(e) => setQ(e.target.value)} />
          </TableActions>
          <Table>
            <Table.Header>
              <Table.HeaderRow>
                {['id', 'name', 'category', 'severity', 'destinations', 'audiences', 'aliases', ''].map((h) => (
                  <Table.HeadCell key={h}>{h}</Table.HeadCell>
                ))}
              </Table.HeaderRow>
            </Table.Header>
            <Table.Body>
              {rows.map((e) => (
                <Table.Row key={e.id} className={'cursor-pointer hover:[&_td>div]:bg-hover ' + (e.public ? 'opacity-50' : '')} onClick={() => setEdit(e)}>
                  <Table.Cell className="font-mono text-[12px]">{e.id}</Table.Cell>
                  <Table.Cell className="max-w-[22rem] truncate">{e.name}</Table.Cell>
                  <Table.Cell className="text-secondary">{e.category}</Table.Cell>
                  <Table.Cell><SeverityBadge severity={e.severity} /></Table.Cell>
                  <Table.Cell className="text-[12px]">{e.allowed_destinations.join(', ')}</Table.Cell>
                  <Table.Cell className="text-secondary">{e.allowed_audiences.length}</Table.Cell>
                  <Table.Cell className="text-secondary">{e.aliases.length}</Table.Cell>
                  <Table.Cell>{e.public && <Badge color="neutral">public</Badge>}</Table.Cell>
                </Table.Row>
              ))}
            </Table.Body>
          </Table>
        </>
      )}
      {edit && meta && <EntryModal entry={edit} meta={meta} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); reload() }} />}
      {modal === 'import' && <ImportModal onClose={() => setModal(null)} onSaved={() => { setModal(null); reload() }} />}
      {modal === 'versions' && <VersionsModal kind="register" onClose={() => setModal(null)} onChange={reload} />}
    </>
  )
}

function EntryModal({ entry, meta, onClose, onSaved }: { entry: Entry; meta: Meta; onClose: () => void; onSaved: () => void }) {
  const [e, setE] = useState<Entry>(entry)
  const [busy, setBusy] = useState(false)
  const toast = useToast()
  const isNew = !entry.id
  const set = <K extends keyof Entry>(k: K) => (v: Entry[K]) => setE({ ...e, [k]: v })
  const save = async () => {
    setBusy(true)
    try {
      const r = isNew
        ? await api<{ version: number; entry: Entry }>('/register/entries', { method: 'POST', body: e })
        : await api<{ version: number; entry: Entry }>(`/register/entries/${e.id}`, { method: 'PUT', body: e })
      toast(`${r.entry.id} saved · register v${r.version}`)
      onSaved()
    } catch (err) {
      toast(err instanceof ApiError ? err.message : 'Save failed', 'error')
    } finally {
      setBusy(false)
    }
  }
  const togglePublic = async () => {
    const r = await api<{ version: number }>(`/register/entries/${e.id}/public`, { method: 'POST', body: { public: !e.public } })
    toast(`${e.id} ${e.public ? 'is confidential again' : 'marked public'} · register v${r.version}`)
    onSaved()
  }
  return (
    <SideModal
      title={isNew ? 'New register entry' : `${e.id} · ${entry.name}`}
      subtitle={isNew ? 'The next free R number is assigned on save.' : 'Saving creates a new register version.'}
      onClose={onClose}
      footer={
        <>
          {!isNew && (
            <Button variant="ghost" size="sm" className="mr-auto" onClick={togglePublic}>
              {e.public ? 'Unmark public' : 'Mark public'}
            </Button>
          )}
          <Button variant="secondary" size="sm" onClick={onClose}>
            Cancel
          </Button>
          <Button size="sm" loading={busy} onClick={save}>
            Save
          </Button>
        </>
      }
    >
      <TextField label="Name" value={e.name} onChange={set('name')} help="A codename or short name, as people would write it." />
      <ListField label="Aliases" value={e.aliases} onChange={set('aliases')} help="Exact identifiers, one per line. The rules layer matches them (as HMACs) and forces the decoder." />
      <div className="grid grid-cols-2 gap-4">
        <SelectField label="Category" value={e.category} options={meta.categories} onChange={set('category')} allowEmpty="choose" />
        <SelectField label="Severity" value={e.severity} options={meta.severities} onChange={set('severity')} />
      </div>
      <TextArea label="Description" value={e.description} onChange={set('description')} rows={4} help="What is secret. Abstract: no exact values." />
      <ListField label="Public facts" value={e.public_facts} onChange={set('public_facts')} help="Facts about the topic that are not confidential, one per line." />
      <MultiCheck label="Allowed destinations" options={meta.destinations} value={e.allowed_destinations} onChange={set('allowed_destinations')} help="The widest one decides: internal_only < internal_model < approved_vendor_llm < any_llm." />
      <MultiCheck label="Allowed audiences" options={meta.audiences} value={e.allowed_audiences} onChange={set('allowed_audiences')} />
      <div className="grid grid-cols-2 gap-4">
        <TextField label="Owner" value={e.owner ?? ''} onChange={(v) => setE({ ...e, owner: v || undefined })} />
        <TextField label="Review by" value={e.review_by ?? ''} placeholder="YYYY-MM-DD" onChange={(v) => setE({ ...e, review_by: v || undefined })} />
      </div>
    </SideModal>
  )
}

function ImportModal({ onClose, onSaved }: { onClose: () => void; onSaved: () => void }) {
  const [text, setText] = useState('')
  const toast = useToast()
  return (
    <SideModal
      title="Import register"
      subtitle="A company file (with `register:`) or a YAML list of entries. Replaces the active register as a new version."
      onClose={onClose}
      footer={
        <>
          <Button variant="secondary" size="sm" onClick={onClose}>
            Cancel
          </Button>
          <Button
            size="sm"
            onClick={async () => {
              try {
                const r = await api<{ version: number }>('/register/import', { method: 'POST', body: { yaml: text } })
                toast(`Imported · register v${r.version}`)
                onSaved()
              } catch (err) {
                toast(err instanceof ApiError ? err.message : 'Import failed', 'error')
              }
            }}
          >
            Import
          </Button>
        </>
      }
    >
      <TextArea label="YAML" value={text} onChange={setText} rows={22} mono />
    </SideModal>
  )
}
