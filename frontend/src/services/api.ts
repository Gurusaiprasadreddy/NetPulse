import type {
  Alert, AlertStatus, CaptureStatus, DetectionRule, Host, HostDetail, InterfaceList, MLStatus, ModuleStatus, Session,
  SessionDetail, SystemHealth, Traceroute, Uptime,
} from '../types/api'

// Empty by default: Vite (development) and nginx (Docker) forward /api to the backend.
const BASE = `${(import.meta.env.VITE_API_BASE_URL as string | undefined) ?? ''}/api/v1`

export const SIGNED_OUT = 'netpulse-signed-out'

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response
  try {
    response = await fetch(BASE + path, init)
  } catch {
    throw new Error('Cannot reach the NetPulse backend. Is it running?')
  }
  // The session ended: let AuthGate show the login page
  if (response.status === 401 && !path.startsWith('/auth/')) window.dispatchEvent(new Event(SIGNED_OUT))
  if (!response.ok) {
    const body = (await response.json().catch(() => null)) as { detail?: unknown } | null
    throw new Error(
      typeof body?.detail === 'string'
        ? body.detail
        : response.status >= 500
          ? 'The NetPulse backend is not responding.'
          : `Request failed (HTTP ${response.status}).`,
    )
  }
  return (response.status === 204 ? undefined : await response.json()) as T
}

const send = <T>(method: string, path: string, body?: unknown) =>
  request<T>(path, {
    method,
    headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  })

export const api = {
  authStatus: () => request<{ required: boolean; signed_in: boolean }>('/auth/status'),
  login: (password: string) => send<void>('POST', '/auth/login', { password }),
  logout: () => send<void>('POST', '/auth/logout'),
  interfaces: () => request<InterfaceList>('/capture/interfaces'),
  start: (name: string, filter: string) =>
    send<CaptureStatus>('POST', '/capture/start', { interface: name, bpf_filter: filter || null }),
  demo: () => send<CaptureStatus>('POST', '/capture/demo'),
  stop: () => send<CaptureStatus>('POST', '/capture/stop'),
  importPcap: (file: File) => {
    const form = new FormData()
    form.append('file', file)
    return request<{ session_id: string; packets: number; alerts: number; truncated: boolean }>('/capture/pcap', {
      method: 'POST',
      body: form,
    })
  },
  sessions: () => request<Session[]>('/sessions'),
  session: (id: string) => request<SessionDetail>(`/sessions/${id}`),
  deleteSession: (id: string) => send<void>('DELETE', `/sessions/${id}`),
  exportUrl: (id: string) => `${BASE}/sessions/${id}/export.csv`,
  reportUrl: (id: string) => `${BASE}/sessions/${id}/report.pdf`,
  alerts: (filters: Record<string, string>) =>
    request<{ alerts: Alert[]; open_count: number }>(`/alerts?${new URLSearchParams(filters)}`),
  setAlertStatus: (id: string, status: AlertStatus) => send<Alert>('PATCH', `/alerts/${id}`, { status }),
  acknowledgeAll: () => send<{ updated: number }>('POST', '/alerts/acknowledge-all'),
  uptime: () => request<Uptime[]>('/network/uptime'),
  traceroute: (host: string) => send<Traceroute>('POST', '/network/traceroute', { host }),
  hosts: () => request<{ total: number; owners_available: boolean; hosts: Host[] }>('/analytics/hosts'),
  host: (ip: string) => request<HostDetail>(`/analytics/hosts/${encodeURIComponent(ip)}`),
  modules: () => request<ModuleStatus[]>('/system/modules'),
  testNotifications: () => send<Record<string, string | null>>('POST', '/system/notifications/test'),
  systemHealth: () => request<SystemHealth>('/health'),
  rules: () => request<DetectionRule[]>('/detection/rules'),
  mlStatus: () => request<MLStatus>('/ml/status'),
  train: (source: 'live' | 'sample') =>
    send<{ version: string; sample_count: number; excluded_seconds: number }>('POST', '/ml/train', { source }),
}

export function liveSocketUrl(): string {
  const url = new URL(`${BASE}/ws/live`, window.location.href)
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:'
  return url.toString()
}
