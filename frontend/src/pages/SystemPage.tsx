import { useCallback, useEffect, useState } from 'react'
import { Card, Empty, ErrorNote, Intro, ModuleLabel } from '../components/common/ui'
import { useLive } from '../hooks/live'
import { useTheme } from '../hooks/theme'
import { useAsync } from '../hooks/useAsync'
import { api } from '../services/api'
import { desktopAlertsEnabled, notificationsSupported, setDesktopAlerts } from '../utils/notifications'

const RETENTION: Record<string, string> = {
  metrics_1s_days: 'Traffic per second',
  metrics_1m_days: 'Traffic per minute',
  endpoint_stats_days: 'Host statistics',
  health_checks_days: 'Health checks',
  alerts_days: 'Alerts',
}

function MessageTest() {
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<Record<string, string | null> | null>(null)
  const [error, setError] = useState<string | null>(null)
  const test = async () => {
    setBusy(true)
    setResult(null)
    setError(null)
    try {
      setResult(await api.testNotifications())
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  return (
    <div className="border-t border-line pt-4">
      <p>Email and Telegram</p>
      <p className="mb-2 text-xs text-muted">Alerts reach you while the dashboard is closed. Set them up in .env.</p>
      <button type="button" className="btn" disabled={busy} onClick={() => void test()}>{busy ? 'Sending…' : 'Send test message'}</button>
      {error && <div className="mt-3"><ErrorNote>{error}</ErrorNote></div>}
      {result && Object.entries(result).map(([channel, problem]) => (
        <p key={channel} role="status" className="mt-2">
          {channel === 'email' ? 'Email' : 'Telegram'}: {problem ? `not sent, ${problem}` : 'sent'}
        </p>
      ))}
    </div>
  )
}

export function SystemPage() {
  const { status } = useLive()
  const { name, toggle } = useTheme()
  const running = status?.running
  const { data, error, reload } = useAsync(useCallback(() => api.modules(), []))
  const system = useAsync(useCallback(() => api.systemHealth(), []))
  const [desktop, setDesktop] = useState(desktopAlertsEnabled)
  const [blocked, setBlocked] = useState(false)

  useEffect(() => {
    void reload()
    const timer = window.setInterval(() => void reload(), 5000)
    return () => window.clearInterval(timer)
  }, [running, reload])

  const switchDesktop = async (on: boolean) => {
    const enabled = await setDesktopAlerts(on)
    setDesktop(enabled)
    setBlocked(on && !enabled)
  }

  const info = system.data
  return (
    <>
      <Intro>What each part of NetPulse is doing now. "Ready" means it starts working once a capture runs.</Intro>
      {error && <ErrorNote>{error}</ErrorNote>}
      <Card title="Modules">
        {data ? (
          <ul className="divide-y divide-line/60">
            {data.map((m) => (
              <li key={m.name} className="grid gap-x-4 gap-y-1 py-2.5 text-sm first:pt-0 last:pb-0 sm:grid-cols-[180px_110px_1fr]">
                <span className="font-medium">{m.name}</span>
                <ModuleLabel state={m.state} />
                <span className="text-muted">{m.detail}</span>
              </li>
            ))}
          </ul>
        ) : <Empty>{error ? 'Status unavailable' : 'Loading…'}</Empty>}
      </Card>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Preferences" hint="Saved in this browser">
          <div className="space-y-4 text-sm">
            <label className="flex items-start gap-3">
              <input type="checkbox" className="mt-0.5" checked={name === 'light'} onChange={toggle} />
              <span>Light theme<span className="block text-xs text-muted">Easier to read on a projector or in print</span></span>
            </label>
            <label className="flex items-start gap-3">
              <input type="checkbox" className="mt-0.5" disabled={!notificationsSupported} checked={desktop} onChange={(e) => void switchDesktop(e.target.checked)} />
              <span>
                Desktop notifications
                <span className="block text-xs text-muted">
                  {notificationsSupported
                    ? 'For medium alerts and above, while NetPulse is open in a background tab'
                    : 'This browser does not support notifications'}
                </span>
              </span>
            </label>
            {blocked && <ErrorNote>The browser blocked notifications. Allow them for this site in the address bar, then try again.</ErrorNote>}
            <MessageTest />
          </div>
        </Card>
        <Card title="About this installation">
          {system.error ? <ErrorNote>{system.error}</ErrorNote> : (
            <dl className="space-y-2 text-sm">
              {[
                ['Version', info?.version],
                ['System', info && `${info.platform.os} ${info.platform.release}`],
                ['Python', info?.platform.python_version],
                ...Object.entries(info?.retention_policy ?? {}).map(([k, v]) => [RETENTION[k] ?? k, `Kept ${v} days`]),
              ].map(([k, v]) => (
                <div key={k} className="flex justify-between gap-3"><dt className="text-muted">{k}</dt><dd>{v ?? '–'}</dd></div>
              ))}
            </dl>
          )}
        </Card>
      </div>
    </>
  )
}
