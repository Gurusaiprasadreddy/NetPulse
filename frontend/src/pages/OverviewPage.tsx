import {
  ArrowDown, ArrowUp, Bell, FileUp, FlaskConical, Radio, Rows3, Users, type LucideIcon,
} from 'lucide-react'
import { useCallback, type ReactNode } from 'react'
import { ProtocolMix, RankedBars } from '../components/charts/bars'
import { PROTOCOLS } from '../components/charts/theme'
import { Sparkline, TimeChart } from '../components/charts/TimeChart'
import { Card, DemoBadge, Empty, SeverityLabel, Stat, TargetStatus } from '../components/common/ui'
import { useCapture } from '../hooks/capture'
import { useLive } from '../hooks/live'
import { useTheme } from '../hooks/theme'
import { useAsync } from '../hooks/useAsync'
import { api } from '../services/api'
import type { Snapshot } from '../types/api'
import { formatBits, formatBytes, formatCount, formatDateTime, formatMs, formatTime } from '../utils/format'

const more = (href: string, label: string) => <a href={href} className="link shrink-0 text-xs">{label}</a>

function HealthCard() {
  const { health } = useLive()
  return (
    <Card title="Network health" action={more('#/health', 'Details')}>
      {!health?.targets.length ? (
        <Empty>{health && !health.enabled ? 'Health checks are switched off' : 'First checks are running…'}</Empty>
      ) : (
        <ul className="divide-y divide-line/60">
          {health.targets.map((t) => (
            <li key={t.target_name} className="flex items-center justify-between gap-3 py-2.5 text-sm first:pt-0 last:pb-0">
              <span className="min-w-0">
                <span className="block truncate font-medium">{t.target_name}</span>
                <span className="text-xs text-muted">
                  {t.status === 'down' ? 'No answer' : `${formatMs(t.rtt_avg_ms)}, ${t.packet_loss_pct}% loss`}
                </span>
              </span>
              <TargetStatus status={t.status} />
            </li>
          ))}
        </ul>
      )}
    </Card>
  )
}

function AlertsCard() {
  const { recentAlerts } = useLive()
  return (
    <Card title="Latest alerts" action={more('#/alerts', 'View all')}>
      {recentAlerts.length === 0 ? <Empty>No alerts yet</Empty> : (
        <ul className="divide-y divide-line/60">
          {recentAlerts.slice(0, 4).map((a) => (
            <li key={a.id} className="py-2.5 text-sm first:pt-0 last:pb-0">
              <div className="flex items-center justify-between gap-2">
                <SeverityLabel severity={a.severity} />
                <span className="text-xs text-muted">{formatDateTime(a.detected_at)}</span>
              </div>
              <p className="mt-1 break-words">{a.summary}</p>
            </li>
          ))}
        </ul>
      )}
    </Card>
  )
}

function Choice({ icon: Icon, title, children, action }: { icon: LucideIcon; title: string; children: ReactNode; action: ReactNode }) {
  return (
    <div className="flex flex-col items-start rounded-lg border border-line bg-surface p-5">
      <Icon className="h-5 w-5 text-link" aria-hidden />
      <h2 className="mt-3 font-semibold">{title}</h2>
      <p className="mb-4 mt-1 text-sm text-muted">{children}</p>
      <div className="mt-auto">{action}</div>
    </div>
  )
}

function Idle() {
  const { connected } = useLive()
  const { openDialog, demo, busy } = useCapture()
  const { data: sessions } = useAsync(useCallback(() => api.sessions(), []))
  return (
    <>
      <div className="grid gap-4 md:grid-cols-3">
        <Choice icon={Radio} title="Watch your network"
          action={<button type="button" className="btn btn-primary" disabled={busy || !connected} onClick={openDialog}>Start capture</button>}>
          Read live packets from your Wi-Fi or Ethernet card and see what your computer is talking to.
        </Choice>
        <Choice icon={FlaskConical} title="Try the demo"
          action={<button type="button" className="btn" disabled={busy || !connected} onClick={() => void demo()}>Run demo</button>}>
          Simulated traffic with a port scan, floods and other attacks, so you can watch detection work safely.
        </Choice>
        <Choice icon={FileUp} title="Analyse a file" action={<a href="#/history" className="btn">Import capture file</a>}>
          Open a .pcap or .pcapng file saved by Wireshark or tcpdump and get the same analysis.
        </Choice>
      </div>
      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Recent sessions" action={more('#/history', 'View all')}>
          {sessions?.length ? (
            <ul className="divide-y divide-line/60">
              {sessions.slice(0, 5).map((s) => (
                <li key={s.id} className="py-2.5 text-sm first:pt-0 last:pb-0">
                  <span className="flex items-center justify-between gap-2">
                    <a href={`#/history/${s.id}`} className="link truncate">{s.name ?? 'Session'}</a>
                    {s.is_sample && <DemoBadge />}
                  </span>
                  <span className="text-xs text-muted">{formatDateTime(s.started_at)}, {formatCount(s.total_packets)} packets</span>
                </li>
              ))}
            </ul>
          ) : <Empty>{sessions ? 'Your captures will be listed here' : 'Loading…'}</Empty>}
        </Card>
        <HealthCard />
        <AlertsCard />
      </div>
    </>
  )
}

/** A capture that stays empty usually listens in the wrong place, so say that instead of waiting forever. */
function NoPackets({ snapshot: { time, status, totals } }: { snapshot: Snapshot }) {
  const waited = status.started_at ? Date.parse(time) - Date.parse(status.started_at) : 0
  const stuck = status.mode === 'live' && waited > 10_000
  return (
    <Card>
      <Empty>
        {!stuck ? 'Waiting for packets…' : totals.packets > 0 ? 'No packets in the last 60 seconds. The network is quiet or disconnected.' : (
          <>
            No packets on “{status.interface}” yet. Open a website to create some traffic.
            <br />
            Still nothing? Press Stop and choose the interface you use for the internet, usually Wi-Fi
            {status.bpf_filter ? ', with “All traffic”' : ''}.
          </>
        )}
      </Empty>
    </Card>
  )
}

function Live({ snapshot }: { snapshot: Snapshot }) {
  const { openAlerts } = useLive()
  const { chart } = useTheme()
  const { timeline, rates, totals } = snapshot
  const labels = timeline.map((p) => formatTime(p.t))
  return (
    <>
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-5">
        <Stat label="Download" icon={ArrowDown} value={formatBits(rates.bits_in_per_s)}>
          <Sparkline values={timeline.map((p) => p.bytes_in)} color={chart.download} />
        </Stat>
        <Stat label="Upload" icon={ArrowUp} value={formatBits(rates.bits_out_per_s)}>
          <Sparkline values={timeline.map((p) => p.bytes_out)} color={chart.upload} />
        </Stat>
        <Stat label="Packets per second" icon={Rows3} href="#/traffic" value={formatCount(Math.round(rates.packets_per_s))}>
          <Sparkline values={timeline.map((p) => p.packets)} color={chart.single} />
        </Stat>
        <Stat label="Active hosts" icon={Users} href="#/hosts" value={formatCount(snapshot.active_hosts)} note="In the last 60 seconds" />
        <Stat className="col-span-2 xl:col-span-1" label="Open alerts" icon={Bell} href="#/alerts" value={formatCount(openAlerts)}
          note={`${formatCount(totals.packets)} packets checked this session`} />
      </div>
      {!timeline.some((p) => p.packets > 0) ? <NoPackets snapshot={snapshot} /> : (
        <>
          <div className="grid gap-4 lg:grid-cols-3">
            <Card className="lg:col-span-2" title="Throughput" hint="Data per second, last 60 seconds">
              <TimeChart label="Download and upload over the last 60 seconds" labels={labels} format={formatBits} height={260}
                series={[
                  { name: 'Download', color: chart.download, values: timeline.map((p) => p.bytes_in * 8) },
                  { name: 'Upload', color: chart.upload, values: timeline.map((p) => p.bytes_out * 8) },
                ]} />
            </Card>
            <HealthCard />
          </div>
          <div className="grid gap-4 lg:grid-cols-3">
            <Card className="lg:col-span-2" title="Packets by protocol" hint="Packets per second, stacked">
              <TimeChart label="Packets per second by protocol" labels={labels} format={formatCount} stacked
                series={PROTOCOLS.map((p) => ({
                  name: p === 'OTHER' ? 'Other' : p, color: chart.protocols[p], values: timeline.map((t) => t[p]),
                }))} />
            </Card>
            <Card title="Protocol mix" hint="Last 60 seconds"><ProtocolMix counts={snapshot.protocols} /></Card>
          </div>
          <div className="grid gap-4 lg:grid-cols-2">
            <Card title="Busiest hosts" hint="Sent and received, last 60 seconds" action={more('#/hosts', 'All hosts')}>
              <RankedBars mono format={formatBytes} rows={snapshot.top_talkers.slice(0, 6).map((t) => ({
                key: t.ip, label: t.ip, href: `#/hosts/${encodeURIComponent(t.ip)}`,
                note: t.is_local ? 'This computer' : undefined, value: t.sent + t.received,
              }))} />
            </Card>
            <AlertsCard />
          </div>
        </>
      )}
    </>
  )
}

export function OverviewPage() {
  const { snapshot, status } = useLive()
  return status?.running && snapshot ? <Live snapshot={snapshot} /> : <Idle />
}
