import { ArrowLeft, Download, FileText, Trash2, Upload } from 'lucide-react'
import { useCallback, useRef, useState } from 'react'
import { ProtocolMix, RankedBars } from '../components/charts/bars'
import { TimeChart } from '../components/charts/TimeChart'
import { AlertItem } from '../components/common/AlertItem'
import { Card, DemoBadge, Empty, ErrorNote, Intro, Stat } from '../components/common/ui'
import { useLive } from '../hooks/live'
import { useTheme } from '../hooks/theme'
import { useAsync } from '../hooks/useAsync'
import { api } from '../services/api'
import type { Session } from '../types/api'
import { formatBits, formatBytes, formatCount, formatDateTime, formatDuration, formatTime } from '../utils/format'

const MODES = { live: 'Live capture', sample: 'Demo', pcap_replay: 'Imported file' }
const STATUSES: Record<string, string> = {
  running: 'Running', stopped: 'Finished', completed: 'Finished', failed: 'Failed', interrupted: 'Interrupted',
}

function SessionView({ id }: { id: string }) {
  const { chart } = useTheme()
  const { data, error } = useAsync(useCallback(() => api.session(id), [id]))
  if (error) return <ErrorNote>{error}</ErrorNote>
  if (!data) return <Card><Empty>Loading…</Empty></Card>
  const { session, timeline } = data
  const labels = timeline.map((p) => formatTime(p.t))
  const unit = data.step_seconds === 1 ? 'Per second' : 'Average per minute'
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <a href="#/history" className="inline-flex items-center gap-1 text-sm link">
            <ArrowLeft className="h-4 w-4" aria-hidden /> All sessions
          </a>
          <h2 className="mt-1 flex flex-wrap items-center gap-3 break-all text-lg font-semibold">
            {session.name ?? 'Session'} {session.is_sample && <DemoBadge />}
          </h2>
          <p className="text-sm text-muted">{MODES[session.mode]}, {formatDateTime(session.started_at)}</p>
        </div>
        <div className="flex gap-2">
          <a className="btn" href={api.exportUrl(id)} download><Download className="h-4 w-4" aria-hidden /> CSV</a>
          <a className="btn btn-primary" href={api.reportUrl(id)} download><FileText className="h-4 w-4" aria-hidden /> PDF report</a>
        </div>
      </div>
      {session.error_message && <ErrorNote>{session.error_message}</ErrorNote>}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Stat label="Packets" value={formatCount(session.total_packets || data.totals.packet_count)} />
        <Stat label="Data" value={formatBytes(session.total_bytes || data.totals.byte_count)} />
        <Stat label="New connections (SYN)" value={formatCount(data.totals.syn_count)} note={`${formatCount(data.totals.rst_count)} resets (RST)`} />
        <Stat label="Alerts" value={String(data.alerts.length)} />
      </div>
      {timeline.length === 0 ? <Card><Empty>No traffic was stored for this session</Empty></Card> : (
        <>
          <div className="grid gap-4 lg:grid-cols-2">
            <Card title="Throughput" hint={unit}>
              <TimeChart label="Throughput over the session" labels={labels} format={formatBits} series={[{ name: 'Throughput', color: chart.single, values: timeline.map((p) => p.bits_per_s) }]} />
            </Card>
            <Card title="Packets per second" hint={unit}>
              <TimeChart label="Packets per second over the session" labels={labels} format={formatCount} series={[{ name: 'Packets', color: chart.single, values: timeline.map((p) => p.packets_per_s) }]} />
            </Card>
          </div>
          <div className="grid gap-4 lg:grid-cols-3">
            <Card title="Protocol mix" hint="Packets"><ProtocolMix counts={data.protocols} /></Card>
            <Card title="Busiest hosts" hint="Sent and received">
              <RankedBars mono format={formatBytes} rows={data.top_hosts.map((h) => ({ key: h.ip, label: h.ip, value: h.sent + h.received }))} />
            </Card>
            <Card title="Busiest services" hint="Protocol and port">
              <RankedBars format={formatBytes} rows={data.top_services.map((s) => ({ key: `${s.protocol}${s.port}`, label: `${s.protocol} port ${s.port}`, value: s.bytes }))} />
            </Card>
          </div>
        </>
      )}
      {data.alerts.length > 0 && (
        <section className="space-y-3">
          <h2 className="font-semibold">Alerts in this session</h2>
          {data.alerts.map((a) => <AlertItem key={a.id} alert={a} />)}
        </section>
      )}
    </div>
  )
}

function SessionList() {
  const { status } = useLive()
  const running = status?.session_id
  const { data, error, reload } = useAsync(useCallback(() => (void running, api.sessions()), [running]))
  const input = useRef<HTMLInputElement>(null)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<string | null>(null)

  const upload = async (file: File) => {
    setBusy(true)
    setMessage(null)
    try {
      const result = await api.importPcap(file)
      window.location.hash = `#/history/${result.session_id}`
    } catch (e) {
      setMessage((e as Error).message)
    } finally {
      setBusy(false)
      if (input.current) input.current.value = ''
    }
  }

  const remove = async (s: Session) => {
    if (!window.confirm(`Delete "${s.name ?? 'session'}" from ${formatDateTime(s.started_at)} with its metrics and alerts?`)) return
    try {
      await api.deleteSession(s.id)
      await reload()
    } catch (e) {
      setMessage((e as Error).message)
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <Intro>Every capture is saved here. You can also import a file saved by Wireshark or tcpdump.</Intro>
        <input ref={input} type="file" accept=".pcap,.pcapng,.cap" hidden onChange={(e) => e.target.files?.[0] && void upload(e.target.files[0])} />
        <button type="button" className="btn btn-primary" disabled={busy} onClick={() => input.current?.click()}>
          <Upload className="h-4 w-4" aria-hidden /> {busy ? 'Analysing…' : 'Import capture file'}
        </button>
      </div>
      {(message || error) && <ErrorNote>{message ?? error}</ErrorNote>}
      <Card>
        {data?.length ? (
          <div className="relative overflow-x-auto">
            <table className="data-table">
              <thead><tr><th>Name</th><th>Type</th><th>Started</th><th className="num">Length</th><th className="num">Packets</th><th className="num">Data</th><th className="num">Alerts</th><th>Status</th><th><span className="sr-only">Actions</span></th></tr></thead>
              <tbody>
                {data.map((s) => (
                  <tr key={s.id}>
                    <td className="max-w-[220px] truncate"><a className="link" href={`#/history/${s.id}`}>{s.name ?? 'Session'}</a></td>
                    <td>{MODES[s.mode]}</td>
                    <td>{formatDateTime(s.started_at)}</td>
                    <td className="num">{s.ended_at && s.mode !== 'pcap_replay' ? formatDuration((Date.parse(s.ended_at) - Date.parse(s.started_at)) / 1000) : '–'}</td>
                    <td className="num">{s.id === running ? '–' : formatCount(s.total_packets)}</td>
                    <td className="num">{s.id === running ? '–' : formatBytes(s.total_bytes)}</td>
                    <td className="num">{s.alert_count}</td>
                    <td>{STATUSES[s.status] ?? s.status}</td>
                    <td className="!pr-0 text-right">
                      <button type="button" className="icon-btn" disabled={s.id === running} aria-label={`Delete ${s.name ?? 'session'}`} onClick={() => remove(s)}>
                        <Trash2 className="h-4 w-4" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : <Empty>{data ? 'No sessions yet' : error ? 'History is unavailable' : 'Loading…'}</Empty>}
      </Card>
    </div>
  )
}

export const HistoryPage = ({ id }: { id?: string }) => (id ? <SessionView key={id} id={id} /> : <SessionList />)
