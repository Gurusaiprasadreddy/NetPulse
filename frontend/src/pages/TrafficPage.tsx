import { Pause, Play } from 'lucide-react'
import { useState } from 'react'
import { RankedBars } from '../components/charts/bars'
import { Address, ProtocolTag } from '../components/common/ProtocolTag'
import { Card, Empty, Intro } from '../components/common/ui'
import { useLive } from '../hooks/live'
import type { HandshakeOutcome, Snapshot } from '../types/api'
import { endpoint, formatBytes, formatCount, formatMs, formatTime } from '../utils/format'

const OUTCOMES: Record<HandshakeOutcome, { label: string; meaning: string }> = {
  established: { label: 'Connected', meaning: 'SYN, SYN-ACK and ACK all seen' },
  refused: { label: 'Refused', meaning: 'The server answered RST: port closed' },
  aborted: { label: 'Aborted', meaning: 'The client gave up' },
  no_reply: { label: 'No reply', meaning: 'SYN sent, nothing came back' },
  half_open: { label: 'Half open', meaning: 'Final ACK never arrived' },
}

export function TrafficPage() {
  const { snapshot: live } = useLive()
  const [frozen, setFrozen] = useState<Snapshot | null>(null)
  const [search, setSearch] = useState('')
  const snapshot = frozen ?? live
  const term = search.trim().toLowerCase()
  const packets = (snapshot?.recent_packets ?? []).filter(
    (p) => !term || `${endpoint(p.src, p.src_port)} ${endpoint(p.dst, p.dst_port)} ${p.protocol} ${p.app ?? ''}`.toLowerCase().includes(term),
  )
  const hs = snapshot?.handshakes

  return (
    <div className="space-y-4">
      <Intro>
        Individual packets as they arrive. Only headers are kept. Packet contents are never stored or shown.
      </Intro>
      <Card title="Latest packets" action={
        <div className="flex gap-2">
          <input className="field w-40 sm:w-56" placeholder="Filter by IP, port or protocol" aria-label="Filter packets"
            value={search} onChange={(e) => setSearch(e.target.value)} />
          <button type="button" className="btn" onClick={() => setFrozen(frozen ? null : live)}>
            {frozen ? <Play className="h-4 w-4" aria-hidden /> : <Pause className="h-4 w-4" aria-hidden />}
            {frozen ? 'Resume' : 'Pause'}
          </button>
        </div>
      }>
        {packets.length === 0 ? <Empty>{term ? 'No recent packet matches' : 'No packets yet. Start a capture or run the demo.'}</Empty> : (
          <div className="max-h-[420px] overflow-auto">
            <table className="data-table">
              <thead className="sticky top-0 bg-surface">
                <tr><th>Time</th><th>Source</th><th>Destination</th><th>Protocol</th><th>Application</th><th>TCP flags</th><th className="num">Size</th></tr>
              </thead>
              <tbody>
                {packets.map((p, i) => (
                  <tr key={i}>
                    <td className="tabular-nums text-muted">{formatTime(p.time)}</td>
                    <td><Address ip={p.src} port={p.src_port} /></td>
                    <td><Address ip={p.dst} port={p.dst_port} /></td>
                    <td><ProtocolTag name={p.protocol} /></td>
                    <td>{p.app ?? '–'}</td>
                    <td>{p.flags ?? '–'}</td>
                    <td className="num">{formatBytes(p.size)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <p className="mt-2 text-xs text-muted">TCP flags: S = SYN, A = ACK, P = PSH (data), F = FIN (close), R = RST (reject)</p>
      </Card>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2" title="TCP handshakes"
          hint={`SYN → SYN-ACK → ACK. Typical round trip: ${formatMs(hs?.median_rtt_ms ?? null)}`}>
          <dl className="mb-3 grid grid-cols-2 gap-2 sm:grid-cols-5">
            {(Object.keys(OUTCOMES) as HandshakeOutcome[]).map((k) => (
              <div key={k} title={OUTCOMES[k].meaning}>
                <dt className="text-xs text-muted">{OUTCOMES[k].label}</dt>
                <dd className="text-lg font-semibold">{formatCount(hs?.counts[k] ?? 0)}</dd>
              </div>
            ))}
          </dl>
          {hs?.recent.length ? (
            <div className="relative overflow-x-auto">
              <table className="data-table">
                <thead><tr><th>Client</th><th>Server</th><th>Result</th><th className="num">SYN to SYN-ACK</th></tr></thead>
                <tbody>
                  {hs.recent.slice(0, 10).map((h, i) => (
                    <tr key={i}>
                      <td className="addr">{h.client}</td><td className="addr">{h.server}</td>
                      <td title={OUTCOMES[h.outcome].meaning}>{OUTCOMES[h.outcome].label}{h.syn_retries > 0 && ` (${h.syn_retries} retries)`}</td>
                      <td className="num">{formatMs(h.syn_to_synack_ms)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : <Empty>No new connections seen yet</Empty>}
        </Card>
        <Card title="Applications" hint="Packets, last 60 seconds">
          {snapshot?.app_protocols.length
            ? <RankedBars format={formatCount} rows={snapshot.app_protocols.map((a) => ({ key: a.name, label: a.name, value: a.packets }))} />
            : <Empty>Nothing yet</Empty>}
        </Card>
      </div>

      <Card title="DNS lookups" hint="Names being translated into IP addresses. Shown live only, never saved.">
        {snapshot?.recent_dns.length ? (
          <div className="relative overflow-x-auto">
            <table className="data-table">
              <thead><tr><th>Time</th><th>Type</th><th>Asked by</th><th>Name</th></tr></thead>
              <tbody>
                {snapshot.recent_dns.map((d, i) => (
                  <tr key={i}>
                    <td className="tabular-nums text-muted">{formatTime(d.time)}</td>
                    <td>{d.is_response ? 'Answer' : 'Question'}</td>
                    <td><Address ip={d.client} /></td>
                    <td>{d.name}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : <Empty>No lookups seen yet. Your browser may encrypt DNS (DNS over HTTPS).</Empty>}
      </Card>
    </div>
  )
}
