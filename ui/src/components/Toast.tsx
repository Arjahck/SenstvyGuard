import { createContext, useCallback, useContext, useState, type ReactNode } from 'react'

type Toast = { id: number; text: string; kind: 'ok' | 'error' }
const Ctx = createContext<(text: string, kind?: 'ok' | 'error') => void>(() => {})

export const useToast = () => useContext(Ctx)

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([])
  const add = useCallback((text: string, kind: 'ok' | 'error' = 'ok') => {
    const id = Date.now() + Math.random()
    setToasts((t) => [...t, { id, text, kind }])
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), kind === 'error' ? 8000 : 4000)
  }, [])
  return (
    <Ctx.Provider value={add}>
      {children}
      <div className="fixed right-4 bottom-4 z-(--z-toast) flex flex-col gap-2">
        {toasts.map((t) => (
          <div
            key={t.id}
            role="status"
            className={
              'text-sans-md shadow-menu max-w-sm rounded-md border px-4 py-3 ' +
              (t.kind === 'ok' ? 'bg-accent text-accent border-accent-secondary' : 'bg-destructive text-destructive border-destructive-secondary')
            }
          >
            {t.text}
          </div>
        ))}
      </div>
    </Ctx.Provider>
  )
}
