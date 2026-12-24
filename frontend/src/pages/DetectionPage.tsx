import { useCallback, useEffect } from 'react'
import { Card, Empty, ErrorNote, Intro, SeverityLabel } from '../components/common/ui'
import { useLive } from '../hooks/live'
import { useAsync } from '../hooks/useAsync'
import { api } from '../services/api'
import { formatCount } from '../utils/format'
import { ModelPanel } from './ModelPanel'

export function DetectionPage() {
  const { recentAlerts } = useLive()
  const { data, error, reload } = useAsync(useCallback(() => api.rules(), []))
  const newest = recentAlerts[0]?.id
  useEffect(() => {
    void reload()
  }, [newest, reload])
  return (
    <>
      <Intro>
        Two detectors run on every capture. Rules catch known attack patterns. A machine learning model points out traffic
        that does not look like yours.
      </Intro>
      {error && <ErrorNote>{error}</ErrorNote>}
      <Card title="Detection rules" hint="Limits can be changed in .env">
        {data ? (
          <ul className="divide-y divide-line/60">
            {data.map((r) => (
              <li key={r.rule} className="grid items-start gap-x-6 gap-y-1 py-3 text-sm first:pt-0 last:pb-0 md:grid-cols-[1fr_260px_90px_110px]">
                <div>
                  <p className="font-medium">{r.name}</p>
                  <p className="mt-0.5 text-muted">{r.description}</p>
                </div>
                <div>
                  <p>{r.limit}</p>
                  {r.setting && <p className="addr mt-0.5 break-all !text-[11px] text-muted">{r.setting}</p>}
                </div>
                <SeverityLabel severity={r.severity} />
                <p className="text-muted md:text-right">{formatCount(r.fired_7d)} in 7 days</p>
              </li>
            ))}
          </ul>
        ) : <Empty>{error ? 'Rules unavailable' : 'Loading…'}</Empty>}
      </Card>
      <ModelPanel />
    </>
  )
}
