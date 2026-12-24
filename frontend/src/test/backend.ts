import { vi } from 'vitest'
import type { Alert, CaptureStatus, Snapshot } from '../types/api'

export const idle: CaptureStatus = {
  running: false, mode: null, session_id: null, interface: null, bpf_filter: null, started_at: null,
  dropped_packets: 0, storage_error: null, ml: { active: false, model: null, last_score: null, trained_on: null },
}
export const running: CaptureStatus = {
  ...idle, running: true, mode: 'sample', session_id: 's1', interface: 'Simulated office network',
  started_at: '2026-01-01T10:00:00Z',
}

export const alert: Alert = {
  id: 'a1', session_id: 's1', detected_at: '2026-01-01T10:00:30Z', is_sample: true, detector_type: 'rule',
  rule: 'port_scan', category: 'reconnaissance', severity: 'medium', score: 1.6, source_ip: '192.168.1.66',
  summary: 'Port scan: 192.168.1.66 probed 24 ports', explanation: 'Looks for open services.', metrics: {}, status: 'open',
}

export function snapshot(status: CaptureStatus): Snapshot {
  const point = { packets: 10, bytes_in: 125000, bytes_out: 1250, TCP: 8, UDP: 1, DNS: 1, ICMP: 0, OTHER: 0 }
  return {
    time: '2026-01-01T10:01:05Z', status, window_seconds: 60,
    rates: { packets_per_s: 10, bits_in_per_s: 1_000_000, bits_out_per_s: 10_000 },
    totals: { packets: 650, bytes: 8_000_000 },
    timeline: status.running ? [{ t: 1767261660, ...point }, { t: 1767261661, ...point }] : [],
    protocols: { TCP: 80, UDP: 10, DNS: 10, ICMP: 0, OTHER: 0 }, app_protocols: [], active_hosts: 3,
    top_talkers: [{ ip: '192.168.1.10', is_local: true, is_private: true, packets: 5, sent: 100, received: 900 }],
    conversations: [],
    handshakes: { counts: { established: 1, refused: 0, aborted: 0, no_reply: 0, half_open: 0 }, pending: 0, median_rtt_ms: 20, recent: [] },
    recent_packets: [], recent_dns: [],
  }
}

type Reply = unknown | ((init?: RequestInit) => { status?: number; body?: unknown })

/** Replaces the backend: answers fetch() from `routes` ("GET /path") and lets the test push live messages. */
export function fakeBackend(routes: Record<string, Reply> = {}, status = idle) {
  const calls: string[] = []
  const sockets: FakeSocket[] = []
  const all: Record<string, Reply> = {
    'GET /auth/status': { required: false, signed_in: true },
    'GET /alerts': { alerts: [], open_count: 0 },
    'GET /sessions': [],
    ...routes,
  }
  class FakeSocket {
    onopen?: () => void
    onmessage?: (e: { data: string }) => void
    onclose?: () => void
    constructor() {
      sockets.push(this)
      queueMicrotask(() => {
        this.onopen?.()
        this.push('snapshot', snapshot(status))
      })
    }
    push(type: string, data: unknown) {
      this.onmessage?.({ data: JSON.stringify({ type, data }) })
    }
    close() {}
  }
  vi.stubGlobal('WebSocket', FakeSocket)
  vi.stubGlobal('fetch', async (input: string, init?: RequestInit) => {
    const url = new URL(input, 'http://localhost')
    const key = `${init?.method ?? 'GET'} ${url.pathname.replace('/api/v1', '')}`
    calls.push(key + url.search)
    if (!(key in all)) return new Response(JSON.stringify({ detail: `No fake for ${key}` }), { status: 404 })
    const reply = all[key]
    const { status: code = 200, body } = typeof reply === 'function' ? reply(init) : { body: reply }
    return new Response(code === 204 ? null : JSON.stringify(body ?? null), { status: code })
  })
  return { calls, push: (type: string, data: unknown) => sockets[sockets.length - 1].push(type, data) }
}
