import { useState } from 'react'

import { Button } from '@oxide/design-system/ui'

import { api, ApiError } from '../api'
import { LogoLockup } from '../components/Logo'

export function Login({ onLogin }: { onLogin: () => void }) {
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  return (
    <div className="flex min-h-full items-center justify-center p-6">
      <form
        className="sg-card w-full max-w-sm p-8"
        onSubmit={async (e) => {
          e.preventDefault()
          setBusy(true)
          setError(null)
          try {
            await api('/login', { method: 'POST', body: { password } })
            onLogin()
          } catch (err) {
            setError(err instanceof ApiError ? err.message : 'Login failed')
          } finally {
            setBusy(false)
          }
        }}
      >
        <div className="mb-6 flex items-center">
          <LogoLockup height={26} />
        </div>
        <label className="sg-label" htmlFor="pw">
          Admin password
        </label>
        <input id="pw" type="password" autoFocus className="sg-input mb-4" value={password} onChange={(e) => setPassword(e.target.value)} />
        {error && <p className="text-sans-md text-destructive mb-4">{error}</p>}
        <Button type="submit" className="w-full" loading={busy}>
          Sign in
        </Button>
      </form>
    </div>
  )
}
