import { useCallback, useEffect, useState } from 'react'
import { AlertItem } from '../components/common/AlertItem'
import { Card, Empty, ErrorNote, Intro } from '../components/common/ui'
import { useLive } from '../hooks/live'
import { useAsync } from '../hooks/useAsync'
import { api } from '../services/api'
import type { AlertStatus } from '../types/api'

export function AlertsPage() {
  const { openAlerts, refreshAlerts, recentAlerts } = useLive()
  const [status, setStatus] = useState('open')
  const [severity, setSeverity] = useState('')
  const [demo, setDemo] = useState(true)
  const [actionError, setActionError] = useState<string | null>(null)
  const load = useCallback(() => {
    const filters: Record<string, string> = { include_sample: String(demo) }
    if (status) filters.status = status
    if (severity) filters.severity = severity
    return api.alerts(filters)
  }, [status, severity, demo])
  const { data, error, loading, reload } = useAsync(load)

  const newest = recentAlerts[0]?.id
  useEffect(() => {
    void reload()
  }, [newest, reload])

  const act = async (action: () => Promise<unknown>) => {
    setActionError(null)
    try {
      await action()
      refreshAlerts()
      await reload()
    } catch (e) {
      setActionError((e as Error).message)
    }
  }

  return (
    <div className="space-y-4">
      <Intro>
        Each alert says what was seen and why it matters. An alert is a hint to investigate, not proof of an attack.
      </Intro>
      <div className="flex flex-wrap items-center gap-3">
        <select className="field" aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="open">Open</option><option value="acknowledged">Acknowledged</option>
          <option value="false_positive">False alarms</option><option value="">Any status</option>
        </select>
        <select className="field" aria-label="Severity" value={severity} onChange={(e) => setSeverity(e.target.value)}>
          <option value="">Any severity</option><option value="critical">Critical</option><option value="high">High</option>
          <option value="medium">Medium</option><option value="low">Low</option>
        </select>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={demo} onChange={(e) => setDemo(e.target.checked)} /> Include demo data
        </label>
        <button type="button" className="btn ml-auto" disabled={openAlerts === 0} onClick={() => act(api.acknowledgeAll)}>
          Acknowledge all open ({openAlerts})
        </button>
      </div>
      {(error || actionError) && <ErrorNote>{actionError ?? error}</ErrorNote>}
      <div className={`space-y-3 ${loading && data ? 'opacity-70' : ''}`}>
        {data?.alerts.map((a) => (
          <AlertItem key={a.id} alert={a} onStatus={(s: AlertStatus) => act(() => api.setAlertStatus(a.id, s))} />
        ))}
        {data?.alerts.length === 0 && <Card><Empty>No alerts match these filters</Empty></Card>}
      </div>
    </div>
  )
}
