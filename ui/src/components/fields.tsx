import type { ReactNode } from 'react'

import { Checkbox } from '@oxide/design-system/ui'

export function Field({ label, help, children }: { label: string; help?: ReactNode; children: ReactNode }) {
  return (
    <div className="mb-5">
      <label className="sg-label">{label}</label>
      {children}
      {help && <p className="sg-help">{help}</p>}
    </div>
  )
}

export function TextField(p: { label: string; value: string; onChange: (v: string) => void; help?: ReactNode; placeholder?: string }) {
  return (
    <Field label={p.label} help={p.help}>
      <input className="sg-input" value={p.value} placeholder={p.placeholder} onChange={(e) => p.onChange(e.target.value)} />
    </Field>
  )
}

export function TextArea(p: { label: string; value: string; onChange: (v: string) => void; help?: ReactNode; rows?: number; mono?: boolean }) {
  const rows = p.rows ?? 3
  return (
    <Field label={p.label} help={p.help}>
      {/* grows with its text (at least `rows` lines, at most 16), so long descriptions show in full */}
      <textarea
        className={'sg-input field-sizing-content ' + (p.mono ? 'font-mono text-[12px]' : '')}
        style={{ minHeight: `calc(${rows}lh + 1rem + 2px)`, maxHeight: `calc(${Math.max(rows, 16)}lh + 1rem + 2px)` }}
        rows={rows}
        value={p.value}
        onChange={(e) => p.onChange(e.target.value)}
      />
    </Field>
  )
}

/** One item per line (aliases, public facts, tools). */
export function ListField(p: { label: string; value: string[]; onChange: (v: string[]) => void; help?: ReactNode }) {
  return (
    <TextArea
      label={p.label}
      help={p.help ?? 'One per line.'}
      value={p.value.join('\n')}
      onChange={(v) => p.onChange(v.split('\n'))}
    />
  )
}

export function SelectField<T extends string>(p: {
  label: string
  value: T | null
  options: readonly T[] | { value: T; label: string }[]
  onChange: (v: T) => void
  help?: ReactNode
  allowEmpty?: string
}) {
  const opts = (p.options as (T | { value: T; label: string })[]).map((o) => (typeof o === 'string' ? { value: o, label: o } : o))
  return (
    <Field label={p.label} help={p.help}>
      <select className="sg-input" value={p.value ?? ''} onChange={(e) => p.onChange(e.target.value as T)}>
        {p.allowEmpty !== undefined && <option value="">{p.allowEmpty}</option>}
        {opts.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </Field>
  )
}

export function MultiCheck(p: { label: string; options: string[]; value: string[]; onChange: (v: string[]) => void; help?: ReactNode }) {
  const set = new Set(p.value)
  return (
    <Field label={p.label} help={p.help}>
      <div className="border-default grid grid-cols-2 gap-x-4 gap-y-1.5 rounded-md border p-3">
        {p.options.map((o) => (
          <Checkbox
            key={o}
            checked={set.has(o)}
            onChange={(e) => {
              const n = new Set(set)
              if (e.target.checked) n.add(o)
              else n.delete(o)
              p.onChange(p.options.filter((x) => n.has(x)))
            }}
          >
            <span className="text-sans-md">{o}</span>
          </Checkbox>
        ))}
      </div>
    </Field>
  )
}
