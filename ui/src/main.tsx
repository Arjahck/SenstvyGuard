import { StrictMode, useEffect, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter, Route, Routes } from 'react-router'

import './styles.css'

import { api, setUnauthorizedHandler } from './api'
import { Shell } from './components/Shell'
import { ToastProvider } from './components/Toast'
import { AgentsPage } from './pages/Agents'
import { DecisionsPage } from './pages/Decisions'
import { KeysPage } from './pages/Keys'
import { Login } from './pages/Login'
import { OverviewPage } from './pages/Overview'
import { PolicyPage } from './pages/Policy'
import { RegisterPage } from './pages/Register'

function App() {
  const [auth, setAuth] = useState<'unknown' | 'in' | 'out'>('unknown')
  useEffect(() => {
    setUnauthorizedHandler(() => setAuth('out'))
    api('/me')
      .then(() => setAuth('in'))
      .catch(() => setAuth('out'))
  }, [])
  if (auth === 'unknown') return null
  if (auth === 'out') return <Login onLogin={() => setAuth('in')} />
  return (
    <Routes>
      <Route element={<Shell onLogout={() => setAuth('out')} />}>
        <Route index element={<OverviewPage />} />
        <Route path="decisions" element={<DecisionsPage />} />
        <Route path="decisions/:id" element={<DecisionsPage />} />
        <Route path="register" element={<RegisterPage />} />
        <Route path="policy" element={<PolicyPage />} />
        <Route path="agents" element={<AgentsPage />} />
        <Route path="keys" element={<KeysPage />} />
      </Route>
    </Routes>
  )
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <ToastProvider>
      <BrowserRouter>
        <App />
      </BrowserRouter>
    </ToastProvider>
  </StrictMode>
)
