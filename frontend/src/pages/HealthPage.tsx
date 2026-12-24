import { type FormEvent, useState } from 'react'
import { TimeChart } from '../components/charts/TimeChart'
import { Card, Empty, ErrorNote, Intro, TargetStatus } from '../components/common/ui'
import { useLive } from '../hooks/live'
import { useTheme } from '../hooks/theme'
import { useAsync } from '../hooks/useAsync'
import { api } from '../services/api'
import type { Traceroute } from '../types/api'
import { formatMs, formatTime } from '../utils/format'

const formatAxis = (v: number) => `${Number(v.toFixed(1))} ms`

function TraceroutePanel() {
  const [host, setHost] = useState('example.com')
  const [result, setResult] = useState<Traceroute | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      setResult(await api.traceroute(host))
    } catch (err) {
      setResult(null)
      setError((err as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card title="Traceroute" hint="Lists the routers between you and a destination">
      <form onSubmit={submit} className="flex flex-wrap gap-2">
        <input className="field min-w-0 flex-1" aria-label="Destination host" value={host} onChange={(e) => setHost(e.target.value)} required />
        <button className="btn btn-primary" disabled={busy}>{busy ? 'Tracing…' : 'Trace route'}</button>
      </form>
      {error && <div className="mt-3"><ErrorNote>{error}</ErrorNote></div>}
      {result && (
        <div className="mt-3 overflow-x-auto">
          <table className="data-table">
            <thead><tr><th>Hop</th><th>Router</th><th className="num">Round trip</th></tr></thead>
            <tbody>
              {result.hops.map((h) => (
                <tr key={h.hop}>
                  <td className="tabular-nums">{h.hop}</td>
                  <td className="addr">{h.ip ?? <span className="text-muted">No answer</span>}</td>
                  <td className="num">{formatMs(h.rtt_ms)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="mt-2 text-sm text-muted">
            {result.reached
              ? `Reached ${result.address} in ${result.hops.length} hops.`
              : `${result.address} did not answer. Many networks block these probes, so the path may still work.`}
          </p>
        </div>
      )}
    </Card>
  )
}

export function HealthPage() {
  const { health } = useLive()
  const { chart } = useTheme()
  const uptime = useAsync(api.uptime)
  return (
    <div className="space-y-4">
      <Intro>
        NetPulse checks these targets every {health?.interval_seconds ?? 15} seconds. Latency is the round-trip time, jitter
        is how much it varies, and packet loss is the share of checks that got no answer.
      </Intro>
      {!health?.targets.length ? <Card><Empty>{health && !health.enabled ? 'Health checks are switched off in .env' : 'First checks are running…'}</Empty></Card> : (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {health.targets.map((t) => {
            const points = health.history[t.target_name] ?? []
            return (
              <Card key={t.target_name} title={t.target_name} hint={t.target_host} action={<TargetStatus status={t.status} />}>
                <dl className="mb-3 grid grid-cols-3 gap-2">
                  {[['Latency', formatMs(t.rtt_avg_ms)], ['Jitter', formatMs(t.jitter_ms)], ['Packet loss', `${t.packet_loss_pct}%`]].map(([k, v]) => (
                    <div key={k}><dt className="text-xs text-muted">{k}</dt><dd className="font-semibold">{v}</dd></div>
                  ))}
                </dl>
                {points.some((p) => p.rtt !== null)
                  ? <TimeChart label={`Latency to ${t.target_name}`} height={110} format={formatAxis} labels={points.map((p) => formatTime(p.t))}
                      series={[{ name: 'Latency', color: chart.single, values: points.map((p) => p.rtt) }]} />
                  : <p className="flex h-[110px] items-center justify-center text-center text-xs text-muted">No answers yet. This network may block this kind of check.</p>}
              </Card>
            )
          })}
        </div>
      )}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Uptime, last 24 hours" hint="Counted only while NetPulse was running">
          {uptime.error ? <ErrorNote>{uptime.error}</ErrorNote> : uptime.data?.length ? (
            <div className="relative overflow-x-auto">
              <table className="data-table">
                <thead><tr><th>Target</th><th className="num">Uptime</th><th className="num">Avg latency</th><th className="num">Avg loss</th><th className="num">Checks</th></tr></thead>
                <tbody>
                  {uptime.data.map((u) => (
                    <tr key={u.target_name}>
                      <td>{u.target_name}</td><td className="num">{u.uptime_pct}%</td><td className="num">{formatMs(u.avg_rtt_ms)}</td>
                      <td className="num">{u.avg_loss_pct}%</td><td className="num">{u.checks}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : <Empty>No checks stored yet</Empty>}
        </Card>
        <TraceroutePanel />
      </div>
    </div>
  )
}
