import type { Protocol } from '../../types/api'
import { formatCount } from '../../utils/format'
import { useTheme } from '../../hooks/theme'
import { PROTOCOLS } from './theme'

/** One whole split into protocol shares, with every value listed below it. */
export function ProtocolMix({ counts }: { counts: Record<Protocol, number> }) {
  const { chart } = useTheme()
  const total = PROTOCOLS.reduce((sum, p) => sum + counts[p], 0)
  const share = (p: Protocol) => (total ? (counts[p] / total) * 100 : 0)
  return (
    <div>
      <div className="flex h-2 gap-0.5 overflow-hidden rounded-full bg-line" aria-hidden>
        {total > 0 &&
          PROTOCOLS.filter((p) => counts[p] > 0).map((p) => (
            <div key={p} title={`${p} ${share(p).toFixed(1)}%`} style={{ width: `${share(p)}%`, background: chart.protocols[p] }} />
          ))}
      </div>
      <table className="data-table mt-3">
        <tbody>
          {PROTOCOLS.map((p) => (
            <tr key={p}>
              <td>
                <span className="mr-2 inline-block h-2.5 w-2.5 rounded-sm" style={{ background: chart.protocols[p] }} />
                {p === 'OTHER' ? 'Other' : p}
              </td>
              <td className="num">{formatCount(counts[p])}</td>
              <td className="num !pr-0 text-muted">{share(p).toFixed(1)}%</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

/** Ranked horizontal bars: name, bar, value. */
export function RankedBars({ rows, format, mono = false }: {
  rows: { key: string; label: string; note?: string; value: number; href?: string }[]
  mono?: boolean
  format: (value: number) => string
}) {
  const { chart } = useTheme()
  const max = Math.max(...rows.map((r) => r.value), 1)
  return (
    <ul className="space-y-2.5">
      {rows.map((r) => (
        <li key={r.key} className="text-sm">
          <div className="flex justify-between gap-3">
            <span className="min-w-0 truncate" title={r.label}>
              {r.href ? <a href={r.href} className={`hover:underline ${mono ? 'addr' : ''}`}>{r.label}</a> : <span className={mono ? 'addr' : ''}>{r.label}</span>}
              {r.note && <span className="ml-2 text-xs text-muted">{r.note}</span>}
            </span>
            <span className="shrink-0 tabular-nums">{format(r.value)}</span>
          </div>
          <div className="mt-1 h-1.5">
            <div className="h-full min-w-[2px] rounded-r" style={{ width: `${(r.value / max) * 100}%`, background: chart.single }} />
          </div>
        </li>
      ))}
    </ul>
  )
}
