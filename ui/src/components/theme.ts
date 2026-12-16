import { useState } from 'react'

export function useTheme(): ['dark' | 'light', () => void] {
  const [theme, setTheme] = useState<'dark' | 'light'>(
    document.documentElement.dataset.theme === 'light' ? 'light' : 'dark'
  )
  const toggle = () => {
    const t = theme === 'dark' ? 'light' : 'dark'
    document.documentElement.dataset.theme = t
    try {
      localStorage.setItem('sg-theme', t)
    } catch {
      /* private mode */
    }
    setTheme(t)
  }
  return [theme, toggle]
}
