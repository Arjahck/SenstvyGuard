import { Button } from '@oxide/design-system/ui'

import { api, type Version } from '../api'
import { fmtTime, useLoad } from '../components/bits'
import { SideModal } from '../components/SideModal'
import { useToast } from '../components/Toast'

/** Version history of one document kind, with re-activate (copies the old version as a new one). */
export function VersionsModal({ kind, onClose, onChange }: { kind: 'register' | 'policy' | 'agents'; onClose: () => void; onChange: () => void }) {
  const { data, reload } = useLoad<{ versions: Version[] }>(`/${kind}/versions`)
  const toast = useToast()
  return (
    <SideModal title={`${kind[0].toUpperCase()}${kind.slice(1)} versions`} subtitle="Every save is a version. Re-activating copies it as a new version." onClose={onClose}>
      <ul className="flex flex-col gap-2">
        {data?.versions.map((v) => (
          <li key={v.version} className="sg-card flex items-center justify-between gap-4 p-3">
            <div>
              <div className="text-sans-md text-raise">
                v{v.version} {v.active ? <span className="text-accent ml-1 text-[12px]">active</span> : null}
              </div>
              <div className="text-sans-sm text-secondary">
                {fmtTime(v.created_at)} · {v.author} · {v.note || 'no note'}
              </div>
            </div>
            {!v.active && (
              <Button
                size="sm"
                variant="secondary"
                onClick={async () => {
                  const r = await api<{ version: number }>(`/${kind}/activate/${v.version}`, { method: 'POST' })
                  toast(`v${v.version} is active again as v${r.version}`)
                  reload()
                  onChange()
                }}
              >
                Re-activate
              </Button>
            )}
          </li>
        ))}
      </ul>
    </SideModal>
  )
}
