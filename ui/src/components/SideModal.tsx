import { useEffect, type ReactNode } from 'react'

import { Close12Icon } from '@oxide/design-system/icons/react'

/** A right-hand panel over the page (the console's side modal look), closed by Escape or the overlay. */
export function SideModal({ title, subtitle, onClose, children, footer, wide }: {
  title: string
  subtitle?: ReactNode
  wide?: boolean
  onClose: () => void
  children: ReactNode
  footer?: ReactNode
}) {
  useEffect(() => {
    const k = (e: KeyboardEvent) => e.key === 'Escape' && onClose()
    window.addEventListener('keydown', k)
    return () => window.removeEventListener('keydown', k)
  }, [onClose])
  return (
    <>
      <div className="fixed inset-0 z-(--z-side-modal-overlay) bg-black/40" onClick={onClose} />
      <div
        role="dialog"
        aria-label={title}
        className={'ox-side-modal bg-raise border-secondary fixed top-0 right-0 bottom-0 z-(--z-side-modal) flex w-full flex-col ' + (wide ? 'max-w-[46rem]' : 'max-w-[32rem]') + ' border-l shadow-modal'}
      >
        <div className="mt-8 mb-6 flex items-start justify-between">
          <div>
            <h2 className="text-sans-2xl text-raise">{title}</h2>
            {subtitle && <div className="text-sans-md text-secondary mt-1">{subtitle}</div>}
          </div>
          <button className="text-secondary hover:bg-hover -mr-2 rounded-md p-2" onClick={onClose} aria-label="Close">
            <Close12Icon />
          </button>
        </div>
        <div className="body flex-1 overflow-y-auto pb-8">{children}</div>
        {footer && (
          <footer className="border-secondary bg-default flex justify-end gap-2 border-t py-3">{footer}</footer>
        )}
      </div>
    </>
  )
}
