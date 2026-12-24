import { NetworkGraph } from '../components/charts/NetworkGraph'
import { Address } from '../components/common/ProtocolTag'
import { Card, Empty, Intro, SCOPE_LABELS } from '../components/common/ui'
import { useLive } from '../hooks/live'
import { useTheme } from '../hooks/theme'
import type { HostScope } from '../types/api'
import { formatBytes, formatCount } from '../utils/format'

export function MapPage() {
  const { snapshot } = useLive()
  const { chart } = useTheme()
  const conversations = snapshot?.conversations ?? []
  return (
    <div className="space-y-4">
      <Intro>
        Who is talking to whom: the 25 biggest conversations of the last 60 seconds. Thicker lines carry more data.
      </Intro>
      <Card>
        <ul className="mb-2 flex flex-wrap gap-4 text-xs text-muted">
          {(Object.entries(chart.scopes) as [HostScope, string][]).map(([scope, color]) => (
            <li key={scope} className="flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-full" style={{ background: color }} />{SCOPE_LABELS[scope]}
            </li>
          ))}
        </ul>
        {conversations.length ? (
          <NetworkGraph conversations={conversations} talkers={snapshot?.top_talkers ?? []} demo={snapshot?.status.mode === 'sample'} />
        ) : <Empty>No conversations yet. Start a capture or run the demo.</Empty>}
      </Card>
      {conversations.length > 0 && (
        <Card title="Conversations">
          <div className="max-h-96 overflow-auto">
            <table className="data-table">
              <thead className="sticky top-0 bg-surface"><tr><th>Host A</th><th>Host B</th><th className="num">Packets</th><th className="num">Data</th></tr></thead>
              <tbody>
                {conversations.map((c) => (
                  <tr key={`${c.a}|${c.b}`}>
                    <td><Address ip={c.a} /></td><td><Address ip={c.b} /></td><td className="num">{formatCount(c.packets)}</td><td className="num">{formatBytes(c.bytes)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  )
}
