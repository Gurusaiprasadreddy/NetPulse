import { useCallback, useEffect, useState } from 'react'
import { Card, Empty, ErrorNote } from '../components/common/ui'
import { useLive } from '../hooks/live'
import { useAsync } from '../hooks/useAsync'
import { api } from '../services/api'
import { formatCount, formatDateTime } from '../utils/format'

const SOURCES = { live: 'My network', sample: 'Demo traffic' } as const

export function ModelPanel() {
  const { status } = useLive()
  const { data, error, reload } = useAsync(useCallback(() => api.mlStatus(), []))
  const [source, setSource] = useState<'live' | 'sample'>('live')
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<string | null>(null)
  const [failure, setFailure] = useState<string | null>(null)
  const available = data?.available_seconds[source] ?? 0
  const running = status?.running
  const minimum = data?.minimum_seconds ?? 120

  // The number of usable seconds grows while a capture runs
  useEffect(() => {
    if (!running) return
    const timer = window.setInterval(() => void reload(), 10000)
    return () => window.clearInterval(timer)
  }, [running, reload])

  const train = async () => {
    setBusy(true)
    setMessage(null)
    setFailure(null)
    try {
      const r = await api.train(source)
      setMessage(`Trained on ${r.sample_count.toLocaleString()} seconds. ${r.excluded_seconds.toLocaleString()} seconds near alerts were left out.`)
      await reload()
    } catch (e) {
      setFailure((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <section className="space-y-4">
      <div className="pt-2">
        <h2 className="font-semibold">Machine learning</h2>
        <p className="mt-1 max-w-3xl text-sm text-muted">
          The model (Isolation Forest) learns what each second of your normal traffic looks like, then points out seconds that
          do not fit.
        </p>
      </div>
      {error && <ErrorNote>{error}</ErrorNote>}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Train a model" hint="Capture normal activity first. The more varied, the fewer false alarms.">
          <div className="flex flex-wrap gap-2">
            <select className="field" aria-label="Training data" value={source} onChange={(e) => setSource(e.target.value as 'live' | 'sample')}>
              {Object.entries(SOURCES).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
            </select>
            <button type="button" className="btn btn-primary" disabled={busy || available < minimum} onClick={train}>
              {busy ? 'Training…' : 'Train model'}
            </button>
          </div>
          <p className="mt-3 text-sm text-muted">
            {formatCount(available)} normal seconds{source === 'live' && data?.live_interface ? ` on ${data.live_interface}` : ''} from the last 72 hours, at least {minimum} needed.
            {data && data.excluded_seconds[source] > 0 && ` ${formatCount(data.excluded_seconds[source])} more are too close to an alert to count.`}
          </p>
          {message && <p role="status" className="mt-3 text-sm">{message}</p>}
          {failure && <div className="mt-3"><ErrorNote>{failure}</ErrorNote></div>}
        </Card>
        <Card title="Right now">
          {status?.running ? (
            status.ml.active ? (
              <dl className="space-y-2 text-sm">
                <div className="flex justify-between gap-3"><dt className="text-muted">Model</dt><dd className="break-all">{status.ml.model}</dd></div>
                <div className="flex justify-between gap-3"><dt className="text-muted">Score of the last second</dt><dd className="tabular-nums">{status.ml.last_score ?? '–'}</dd></div>
                <div className="flex justify-between gap-3"><dt className="text-muted">Meaning</dt><dd>{status.ml.last_score === null ? 'Waiting for traffic' : status.ml.last_score < 0 ? 'Unusual' : 'Normal'}</dd></div>
              </dl>
            ) : status.ml.trained_on ? (
              <Empty>
                Not used for this capture. The model learned from unfiltered traffic on {status.ml.trained_on}, and normal looks
                different elsewhere. Rules are active.
              </Empty>
            ) : <Empty>No model trained for {status.mode === 'sample' ? 'demo traffic' : 'your network'} yet. Rules are active.</Empty>
          ) : <Empty>Start monitoring to see live scores</Empty>}
        </Card>
        <Card title="What the model looks at" hint="Nine numbers for every second of traffic">
          <ul className="list-inside list-disc space-y-1 text-sm">{data?.features.map((f) => <li key={f}>{f}</li>)}</ul>
        </Card>
        <Card title="Trained models">
          {data?.models.length ? (
            <div className="relative overflow-x-auto">
              <table className="data-table">
                <thead><tr><th>Trained</th><th>Data</th><th className="num">Seconds</th><th>In use</th></tr></thead>
                <tbody>{data.models.map((m) => (
                  <tr key={m.version} title={m.version}>
                    <td>{formatDateTime(m.trained_at)}</td><td>{SOURCES[m.source]}</td>
                    <td className="num">{m.sample_count.toLocaleString()}</td><td>{m.is_active ? 'Yes' : 'No'}</td>
                  </tr>
                ))}</tbody>
              </table>
            </div>
          ) : <Empty>None yet</Empty>}
        </Card>
      </div>
    </section>
  )
}
