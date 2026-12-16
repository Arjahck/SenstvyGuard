import { useState } from 'react'

import { Badge, Button, Checkbox } from '@oxide/design-system/ui'

import { api, ApiError, type CustomPattern, type Register } from '../api'
import { ActionBadge, useLoad } from '../components/bits'
import { Field } from '../components/fields'

// Custom patterns of the policy (src/gateway/rules.py): RE2 regexes checked by the rules layer (L1).

const ON_MATCH: { value: CustomPattern['action']; label: string }[] = [
  { value: 'block', label: 'block' },
  { value: 'route_safe', label: 'route to the safe destination' },
  { value: 'warn', label: 'warn' },
  { value: 'decoder', label: 'check with the decoder (skip the encoder)' },
]
const BLANK: CustomPattern = { name: '', pattern: '', ignore_case: true, action: 'block', entry: null }

type TestResult = {
  matches: { name: string; action: string; entry: string | null; spans: { start: number; end: number; decoded: boolean }[] }[]
  credentials: string[]
}

export function PatternsEditor({ patterns, onChange }: { patterns: CustomPattern[]; onChange: (v: CustomPattern[]) => void }) {
  const { data: reg } = useLoad<Register>('/register')
  const setAt = (i: number, patch: Partial<CustomPattern>) => onChange(patterns.map((x, j) => (j === i ? { ...x, ...patch } : x)))
  return (
    <>
      <div className="flex flex-col gap-3">
        {patterns.map((x, i) => (
          <div key={i} className="sg-card">
            <div className="grid grid-cols-[1fr_auto] items-end gap-3">
              <Field label="Name">
                <input className="sg-input" value={x.name} placeholder="e.g. customer_number" onChange={(e) => setAt(i, { name: e.target.value })} />
              </Field>
              <div className="mb-5">
                <Button size="sm" variant="ghost" onClick={() => onChange(patterns.filter((_, j) => j !== i))}>
                  Remove
                </Button>
              </div>
            </div>
            <Field label="Pattern (RE2)">
              <input
                className="sg-input font-mono text-[12px]"
                value={x.pattern}
                placeholder="e.g. \bKD-\d{6}\b"
                spellCheck={false}
                onChange={(e) => setAt(i, { pattern: e.target.value })}
              />
            </Field>
            <div className="grid grid-cols-2 gap-3">
              <Field label="On match">
                <select className="sg-input" value={x.action} onChange={(e) => setAt(i, { action: e.target.value as CustomPattern['action'] })}>
                  {ON_MATCH.map((o) => (
                    <option key={o.value} value={o.value}>
                      {o.label}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Register entry (optional)">
                <select className="sg-input" value={x.entry ?? ''} onChange={(e) => setAt(i, { entry: e.target.value || null })}>
                  <option value="">none</option>
                  {reg?.entries.map((e) => (
                    <option key={e.id} value={e.id}>
                      {e.id} · {e.name}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
            <Checkbox checked={x.ignore_case} onChange={(e) => setAt(i, { ignore_case: e.target.checked })}>
              <span className="text-sans-md">Ignore case</span>
            </Checkbox>
          </div>
        ))}
        <div>
          <Button size="sm" variant="secondary" onClick={() => onChange([...patterns, { ...BLANK }])}>
            Add pattern
          </Button>
        </div>
      </div>
      <p className="sg-help mt-4">
        RE2 syntax: like most regex, without backreferences or lookarounds, so matching stays fast whatever the pattern. Checked against the users' messages,
        system prompts and agent tool results, also after URL and base64 decoding. The action is a minimum: the models can still make a decision stricter.
        Decisions record the pattern's name, never the matched text.
      </p>
      <PatternTester patterns={patterns} />
    </>
  )
}

function PatternTester({ patterns }: { patterns: CustomPattern[] }) {
  const [text, setText] = useState('')
  const [res, setRes] = useState<{ text: string; r: TestResult } | null>(null)
  const [err, setErr] = useState<string | null>(null)
  return (
    <div className="mt-6">
      <Field label="Try the patterns" help="Paste a sample text. It is checked against the patterns above (saved or not) and the credential rules; nothing is stored.">
        <textarea className="sg-input field-sizing-content min-h-20 font-mono text-[12px]" value={text} onChange={(e) => setText(e.target.value)} />
      </Field>
      <Button
        size="sm"
        variant="secondary"
        disabled={!text.trim() || patterns.length === 0}
        onClick={async () => {
          try {
            setErr(null)
            setRes({ text, r: await api<TestResult>('/patterns/test', { method: 'POST', body: { patterns, text } }) })
          } catch (e) {
            setRes(null)
            setErr(e instanceof ApiError ? e.message : 'Test failed')
          }
        }}
      >
        Test
      </Button>
      {err && <p className="text-destructive text-sans-md mt-3">{err}</p>}
      {res && (
        <div className="mt-4 flex flex-col gap-2">
          {res.r.matches.length === 0 && <p className="text-sans-md text-secondary">No pattern matches.</p>}
          {res.r.matches.map((m) => (
            <div key={m.name} className="text-sans-md flex flex-wrap items-center gap-2">
              <span className="text-raise">{m.name}</span>
              {m.action === 'decoder' ? <Badge color="neutral">decoder</Badge> : <ActionBadge action={m.action} />}
              {m.entry && <span className="font-mono text-[12px]">{m.entry}</span>}
              <span className="text-secondary">matched</span>
              {m.spans.map((s, k) => (
                <span key={k} className="inline-code">
                  {s.decoded ? '(decoded text)' : res.text.slice(s.start, s.end)}
                </span>
              ))}
            </div>
          ))}
          {res.r.credentials.length > 0 && (
            <p className="text-sans-md text-secondary">Credential rules also match: {res.r.credentials.join(', ')}.</p>
          )}
        </div>
      )}
    </div>
  )
}
