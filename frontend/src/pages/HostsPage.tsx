import { ArrowLeft } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { RankedBars } from '../components/charts/bars'
import { AlertItem } from '../components/common/AlertItem'
import { Address } from '../components/common/ProtocolTag'
import { Card, Empty, ErrorNote, Intro, SCOPE_LABELS, Stat } from '../components/common/ui'
import { useLive } from '../hooks/live'
import { useAsync } from '../hooks/useAsync'
import { api } from '../services/api'
import type { HostScope } from '../types/api'
import { formatBytes, formatCount, formatOwner, formatTime } from '../utils/format'

/** Reload every few seconds while a capture runs. */
function useRefresh(reload: () => Promise<void>) {
  const { status } = useLive()
  const running = status?.running
  const session = status?.session_id
  useEffect(() => {
    void reload()
    if (!running) return
    const timer = window.setInterval(() => void reload(), 3000)
    return () => window.clearInterval(timer)
  }, [running, session, reload])
}

function HostView({ ip }: { ip: string }) {
  const { data: host, error, reload } = useAsync(useCallback(() => api.host(ip), [ip]))
  const alerts = useAsync(useCallback(() => api.alerts({ source_ip: ip, limit: '10' }), [ip]))
  useRefresh(reload)
  return (
    <>
      <div>
        <a href="#/hosts" className="link inline-flex items-center gap-1 text-sm"><ArrowLeft className="h-4 w-4" aria-hidden /> All hosts</a>
        <h2 className="mt-1 break-all font-mono text-lg font-semibold">{ip}</h2>
        {host && <p className="text-sm text-muted">{formatOwner(host.owner, host.country) || SCOPE_LABELS[host.scope]}, seen from {formatTime(host.first_seen)} to {formatTime(host.last_seen)}</p>}
      </div>
      {error && <ErrorNote>{error}</ErrorNote>}
      {host && (
        <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <Stat label="Sent by this host" value={formatBytes(host.sent)} />
            <Stat label="Received by this host" value={formatBytes(host.received)} />
            <Stat label="Packets" value={formatCount(host.packets)} />
            <Stat label="Talked to" value={formatCount(host.peers.length)} note={`Hosts, last ${Math.round(host.peer_window_seconds / 60)} minutes`} />
          </div>
          <div className="grid gap-4 lg:grid-cols-2">
            <Card title="Talks to" hint={`Last ${Math.round(host.peer_window_seconds / 60)} minutes`}>
              {host.peers.length ? (
                <div className="max-h-80 overflow-auto">
                  <table className="data-table">
                    <thead className="sticky top-0 bg-surface"><tr><th>Host</th><th className="num">Packets</th><th className="num">Data</th></tr></thead>
                    <tbody>
                      {host.peers.map((p) => (
                        <tr key={p.ip}><td><Address ip={p.ip} /></td><td className="num">{formatCount(p.packets)}</td><td className="num">{formatBytes(p.bytes)}</td></tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : <Empty>No recent conversations</Empty>}
            </Card>
            <Card title="Applications" hint="Packets, whole session">
              {host.app_packets.length
                ? <RankedBars format={formatCount} rows={host.app_packets.map((a) => ({ key: a.name, label: a.name, value: a.packets }))} />
                : <Empty>No known application recognised</Empty>}
            </Card>
          </div>
        </>
      )}
      <section className="space-y-3">
        <h2 className="text-sm font-semibold">Alerts caused by this address</h2>
        {alerts.error && <ErrorNote>{alerts.error}</ErrorNote>}
        {alerts.data?.alerts.map((a) => <AlertItem key={a.id} alert={a} />)}
        {alerts.data?.alerts.length === 0 && <Card><Empty>None</Empty></Card>}
      </section>
    </>
  )
}

function HostList() {
  const { data, error, reload } = useAsync(api.hosts)
  useRefresh(reload)
  const [search, setSearch] = useState('')
  const [scope, setScope] = useState<HostScope | ''>('')
  const owners = data?.owners_available
  const term = search.trim().toLowerCase()
  const hosts = (data?.hosts ?? []).filter(
    (h) => (!scope || h.scope === scope) && (!term || `${h.ip} ${h.apps.join(' ')} ${formatOwner(h.owner, h.country)}`.toLowerCase().includes(term)),
  )
  return (
    <>
      <Intro>Every IP address seen in the current or most recent capture. Open one to see who it talks to.</Intro>
      <div className="flex flex-wrap items-center gap-2">
        <input className="field w-72 max-w-full" placeholder="Search address, owner or application" aria-label="Search hosts" value={search} onChange={(e) => setSearch(e.target.value)} />
        <select className="field" aria-label="Location" value={scope} onChange={(e) => setScope(e.target.value as HostScope | '')}>
          <option value="">Any location</option>
          {Object.entries(SCOPE_LABELS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
        {data && data.total > 0 && (
          <span className="ml-auto text-sm text-muted">
            {hosts.length} shown, {formatCount(data.total)} seen
          </span>
        )}
      </div>
      {error && <ErrorNote>{error}</ErrorNote>}
      <Card>
        {hosts.length ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead><tr><th>Address</th><th>Location</th>{owners && <th>Owner</th>}<th>Applications</th><th className="num">Sent</th><th className="num">Received</th><th className="num">Packets</th><th className="num">Last seen</th></tr></thead>
              <tbody>
                {hosts.map((h) => (
                  <tr key={h.ip}>
                    <td className="addr"><a className="link" href={`#/hosts/${encodeURIComponent(h.ip)}`}>{h.ip}</a></td>
                    <td>{SCOPE_LABELS[h.scope]}</td>
                    {owners && <td className="max-w-[280px] truncate" title={h.owner ?? undefined}>{formatOwner(h.owner, h.country) || '–'}</td>}
                    <td className="max-w-[260px] truncate text-muted">{h.apps.join(', ') || '–'}</td>
                    <td className="num">{formatBytes(h.sent)}</td>
                    <td className="num">{formatBytes(h.received)}</td>
                    <td className="num">{formatCount(h.packets)}</td>
                    <td className="num text-muted">{formatTime(h.last_seen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : <Empty>{!data ? 'Loading…' : data.total ? 'No host matches' : 'No hosts yet. Start a capture or run the demo.'}</Empty>}
      </Card>
    </>
  )
}

export const HostsPage = ({ ip }: { ip?: string }) => (ip ? <HostView key={ip} ip={ip} /> : <HostList />)
