import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from 'react'
import { api } from '../services/api'
import type { CaptureStatus } from '../types/api'
import { useLive } from './live'

interface CaptureActions {
  busy: boolean
  error: string | null
  dialogOpen: boolean
  openDialog: () => void
  closeDialog: () => void
  start: (name: string, filter: string) => Promise<boolean>
  demo: () => Promise<boolean>
  stop: () => Promise<boolean>
}

const CaptureContext = createContext<CaptureActions | null>(null)

/** Start and stop monitoring from anywhere in the app. */
export function CaptureProvider({ children }: { children: ReactNode }) {
  const { setStatus } = useLive()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [dialogOpen, setDialogOpen] = useState(false)

  const run = useCallback(
    async (action: () => Promise<CaptureStatus>) => {
      setBusy(true)
      setError(null)
      try {
        setStatus(await action())
        setDialogOpen(false)
        return true
      } catch (e) {
        setError((e as Error).message)
        return false
      } finally {
        setBusy(false)
      }
    },
    [setStatus],
  )

  const value = useMemo<CaptureActions>(
    () => ({
      busy, error, dialogOpen,
      openDialog: () => {
        setError(null)
        setDialogOpen(true)
      },
      closeDialog: () => setDialogOpen(false),
      start: (name, filter) => run(() => api.start(name, filter)),
      demo: () => run(api.demo),
      stop: () => run(api.stop),
    }),
    [busy, error, dialogOpen, run],
  )
  return <CaptureContext.Provider value={value}>{children}</CaptureContext.Provider>
}

export function useCapture(): CaptureActions {
  const value = useContext(CaptureContext)
  if (!value) throw new Error('useCapture must be used inside CaptureProvider')
  return value
}
