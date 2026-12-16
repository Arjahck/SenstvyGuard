import cn from 'classnames'
import { NavLink, Outlet } from 'react-router'

import {
  AccessToken16Icon,
  Document16Icon,
  Integration16Icon,
  Logs16Icon,
  Moon12Icon,
  Overview16Icon,
  Security16Icon,
  SignOut16Icon,
  Sun12Icon,
} from '@oxide/design-system/icons/react'

import { api } from '../api'
import { contentPaneClass, pageContainerClass, sidebarWrapperClass, topBarHomeCellClass, topBarWrapperClass } from '../vendor/oxide/layout'
import { LogoLockup } from './Logo'
import { useTheme } from './theme'

const NAV = [
  { to: '/', label: 'Overview', icon: <Overview16Icon /> },
  { to: '/decisions', label: 'Decisions', icon: <Logs16Icon /> },
  { to: '/register', label: 'Register', icon: <Document16Icon /> },
  { to: '/policy', label: 'Policy', icon: <Security16Icon /> },
  { to: '/agents', label: 'Agents', icon: <Integration16Icon /> },
  { to: '/keys', label: 'API keys', icon: <AccessToken16Icon /> },
]

export function Shell({ onLogout }: { onLogout: () => void }) {
  const [theme, toggle] = useTheme()
  return (
    <div className={pageContainerClass}>
      <header className={topBarWrapperClass}>
        <div className={topBarHomeCellClass}>
          <NavLink to="/" className="flex h-full items-center px-4" aria-label="SenstvyGuard: overview">
            <LogoLockup height={18} />
          </NavLink>
        </div>
        <div className="flex items-center justify-between px-4">
          <span className="text-sans-md text-secondary">Decision service · admin</span>
          <div className="flex items-center gap-2">
            <button
              className="text-secondary hover:bg-hover flex h-8 w-8 items-center justify-center rounded-md"
              onClick={toggle}
              title={theme === 'dark' ? 'Light theme' : 'Dark theme'}
              aria-label="Toggle theme"
            >
              {theme === 'dark' ? <Sun12Icon /> : <Moon12Icon />}
            </button>
            <button
              className="text-mono-sm text-secondary hover:bg-hover flex h-8 items-center gap-2 rounded-md px-3"
              onClick={async () => {
                await api('/logout', { method: 'POST' })
                onLogout()
              }}
            >
              <SignOut16Icon /> Sign out
            </button>
          </div>
        </div>
      </header>
      <nav className={cn(sidebarWrapperClass, 'max-1000:hidden')}>
        <ul className="flex flex-col gap-0.5 p-3">
          {NAV.map((n) => (
            <li key={n.to}>
              <NavLink
                to={n.to}
                end={n.to === '/'}
                className={({ isActive }) =>
                  cn(
                    'text-sans-md flex h-8 items-center gap-2 rounded-md px-2 [&>svg]:shrink-0',
                    isActive ? 'bg-accent-secondary text-accent [&>svg]:text-accent-tertiary' : 'text-default hover:bg-hover [&>svg]:text-quaternary'
                  )
                }
              >
                {n.icon}
                {n.label}
              </NavLink>
            </li>
          ))}
        </ul>
      </nav>
      <div className={contentPaneClass}>
        <div className="flex grow flex-col pb-8">
          <main className="*:gutter outline-none">
            <Outlet />
          </main>
        </div>
      </div>
    </div>
  )
}
