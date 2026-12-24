import { useTheme } from '../../hooks/theme'
import type { Protocol } from '../../types/api'

export function ProtocolTag({ name }: { name: string }) {
  const { chart } = useTheme()
  return (
    <span className="inline-flex items-center gap-1.5">
      <span className="h-2 w-2 rounded-sm" style={{ background: chart.protocols[name as Protocol] ?? chart.protocols.OTHER }} aria-hidden />
      {name}
    </span>
  )
}

/** Address with an optional port; the address opens the host's page. */
export function Address({ ip, port }: { ip: string | null; port?: number | null }) {
  if (!ip) return <>–</>
  return (
    <span className="addr">
      <a href={`#/hosts/${encodeURIComponent(ip)}`} className="hover:underline">{ip}</a>
      {port != null && <span className="text-muted">:{port}</span>}
    </span>
  )
}
