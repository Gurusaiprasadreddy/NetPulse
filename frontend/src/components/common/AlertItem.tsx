import { formatDateTime } from '../../utils/format'
import type { Alert, AlertStatus } from '../../types/api'
import { DemoBadge, SeverityLabel } from './ui'

const DETECTORS = { rule: 'Rule', ml: 'Machine learning', health: 'Health check' }
const STATUS: Record<AlertStatus, string> = { open: 'Open', acknowledged: 'Acknowledged', false_positive: 'False alarm' }

export function AlertItem({ alert, onStatus }: { alert: Alert; onStatus?: (status: AlertStatus) => void }) {
  const evidence = Object.entries(alert.metrics).filter(([, v]) => ['string', 'number'].includes(typeof v))
  return (
    <article className="rounded-lg border border-line bg-surface p-4">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted">
        <span className="text-ink"><SeverityLabel severity={alert.severity} /></span>
        <span>{formatDateTime(alert.detected_at)}</span>
        <span>{DETECTORS[alert.detector_type]}</span>
        <span>{STATUS[alert.status]}</span>
        {alert.is_sample && <DemoBadge />}
      </div>
      <h3 className="mt-2 break-words font-medium">{alert.summary}</h3>
      <p className="mt-1 max-w-3xl text-sm text-muted">{alert.explanation}</p>
      {evidence.length > 0 && (
        <dl className="mt-3 flex flex-wrap gap-x-5 gap-y-1 text-xs">
          {evidence.map(([key, value]) => (
            <div key={key} className="flex gap-1.5">
              <dt className="text-muted">{key.replaceAll('_', ' ')}</dt>
              <dd className="break-all">{String(value)}</dd>
            </div>
          ))}
        </dl>
      )}
      {onStatus && (
        <div className="mt-3 flex flex-wrap gap-2">
          {alert.status === 'open' ? (
            <>
              <button type="button" className="btn !py-1 text-xs" onClick={() => onStatus('acknowledged')}>Acknowledge</button>
              <button type="button" className="btn !py-1 text-xs" onClick={() => onStatus('false_positive')}>Mark as false alarm</button>
            </>
          ) : (
            <button type="button" className="btn !py-1 text-xs" onClick={() => onStatus('open')}>Reopen</button>
          )}
        </div>
      )}
    </article>
  )
}
