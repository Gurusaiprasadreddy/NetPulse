import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { api, liveSocketUrl } from '../services/api'
import { notifyDesktop } from '../utils/notifications'
import type { Alert, CaptureStatus, NetworkHealth, Snapshot } from '../types/api'

interface LiveState {
  connected: boolean
  snapshot: Snapshot | null
  status: CaptureStatus | null
  health: NetworkHealth | null
  openAlerts: number
  recentAlerts: Alert[]
  toasts: Alert[]
  error: string | null
  setStatus: (status: CaptureStatus) => void
  dismissToast: (id: string) => void
  dismissError: () => void
  refreshAlerts: () => void
}

const LiveContext = createContext<LiveState | null>(null)

export function LiveProvider({ children }: { children: ReactNode }) {
  const [connected, setConnected] = useState(false)
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null)
  const [status, setStatus] = useState<CaptureStatus | null>(null)
  const [health, setHealth] = useState<NetworkHealth | null>(null)
  const [openAlerts, setOpenAlerts] = useState(0)
  const [recentAlerts, setRecentAlerts] = useState<Alert[]>([])
  const [toasts, setToasts] = useState<Alert[]>([])
  const [error, setError] = useState<string | null>(null)

  const refreshAlerts = useCallback(() => {
    api
      .alerts({ limit: '6' })
      .then((r) => {
        setOpenAlerts(r.open_count)
        setRecentAlerts(r.alerts)
      })
      .catch(() => undefined)
  }, [])

  useEffect(() => {
    let socket: WebSocket
    let retry: number | undefined
    let closed = false

    const connect = () => {
      socket = new WebSocket(liveSocketUrl())
      socket.onopen = () => {
        setConnected(true)
        refreshAlerts()
      }
      socket.onmessage = (event) => {
        const { type, data } = JSON.parse(event.data as string)
        if (type === 'snapshot') {
          setSnapshot(data)
          setStatus(data.status)
        } else if (type === 'health') {
          setHealth(data)
        } else if (type === 'status') {
          setStatus(data)
        } else if (type === 'error') {
          setError(data)
        } else if (type === 'alert') {
          notifyDesktop(data as Alert)
          setToasts((list) => [data as Alert, ...list].slice(0, 3))
          window.setTimeout(() => setToasts((list) => list.filter((a) => a.id !== data.id)), 9000)
          refreshAlerts()
        }
      }
      socket.onclose = () => {
        if (closed) return
        setConnected(false)
        retry = window.setTimeout(connect, 2000)
      }
    }
    connect()
    return () => {
      closed = true
      window.clearTimeout(retry)
      socket.close()
    }
  }, [refreshAlerts])

  const value = useMemo<LiveState>(
    () => ({
      connected, snapshot, status, health, openAlerts, recentAlerts, toasts, error, setStatus, refreshAlerts,
      dismissToast: (id) => setToasts((list) => list.filter((a) => a.id !== id)),
      dismissError: () => setError(null),
    }),
    [connected, snapshot, status, health, openAlerts, recentAlerts, toasts, error, refreshAlerts],
  )
  return <LiveContext.Provider value={value}>{children}</LiveContext.Provider>
}

export function useLive(): LiveState {
  const value = useContext(LiveContext)
  if (!value) throw new Error('useLive must be used inside LiveProvider')
  return value
}
