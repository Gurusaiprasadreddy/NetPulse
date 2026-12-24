import {
  AlertTriangle, CheckCircle2, CircleDashed, CircleMinus, Info, OctagonAlert, XCircle, type LucideIcon,
} from 'lucide-react'
import type { ReactNode } from 'react'
import type { HostScope, ModuleState, Severity } from '../../types/api'

export const SCOPE_LABELS: Record<HostScope, string> = {
  this_computer: 'This computer',
  local_network: 'Local network',
  internet: 'Internet',
  group: 'Group (multicast)',
}

export function Card({ title, hint, action, children, className = '' }: {
  title?: string
  hint?: string
  action?: ReactNode
  children: ReactNode
  className?: string
}) {
  return (
    <section className={`min-w-0 rounded-lg border border-line bg-surface ${className}`}>
      {(title || action) && (
        <div className="flex min-h-[46px] items-center justify-between gap-3 border-b border-line px-4 py-2">
          <div className="flex min-w-0 flex-wrap items-baseline gap-x-2.5">
            {title && <h2 className="text-sm font-semibold">{title}</h2>}
            {hint && <p className="text-xs text-muted">{hint}</p>}
          </div>
          {action}
        </div>
      )}
      <div className="p-4">{children}</div>
    </section>
  )
}

export function Stat({ label, value, note, icon: Icon, href, className = '', children }: {
  className?: string
  label: string
  value: string
  note?: string
  icon?: LucideIcon
  href?: string
  children?: ReactNode
}) {
  return (
    <div className={`relative flex min-w-0 flex-col rounded-lg border border-line bg-surface p-4 ${className}`}>
      <p className="flex items-center justify-between gap-2 text-xs text-muted">
        {href ? <a href={href} className="after:absolute after:inset-0 hover:text-ink">{label}</a> : label}
        {Icon && <Icon className="h-4 w-4 shrink-0" aria-hidden />}
      </p>
      <p className="mt-1.5 truncate text-2xl font-semibold leading-tight">{value}</p>
      {note && <p className="mt-1 text-xs text-muted">{note}</p>}
      {children && <div className="mt-auto pt-3">{children}</div>}
    </div>
  )
}

/** Short explanation under the page title, which itself is in the top bar. */
export const Intro = ({ children }: { children: ReactNode }) => (
  <p className="max-w-3xl text-sm text-muted">{children}</p>
)

export const Empty = ({ children }: { children: ReactNode }) => (
  <p className="py-8 text-center text-sm text-muted">{children}</p>
)

export const ErrorNote = ({ children }: { children: ReactNode }) => (
  <p role="alert" className="flex items-start gap-2 rounded-md border border-[#dc3c3d]/50 bg-[#dc3c3d]/10 px-3 py-2 text-sm">
    <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#dc3c3d]" aria-hidden />
    <span>{children}</span>
  </p>
)

export const DemoBadge = () => (
  <span className="whitespace-nowrap rounded border border-muted/50 px-1.5 py-0.5 text-[11px] font-medium text-muted">Demo data</span>
)

// Status colours always come with an icon and a word, never colour alone.
function IconLabel({ icon: Icon, color, label }: { icon: LucideIcon; color: string; label: string }) {
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-medium">
      <Icon className="h-4 w-4 shrink-0" style={{ color }} aria-hidden />
      {label}
    </span>
  )
}

const NEUTRAL = '#8d97a5'

export function SeverityLabel({ severity }: { severity: Severity }) {
  const look = {
    low: { icon: Info, color: NEUTRAL, label: 'Low' },
    medium: { icon: AlertTriangle, color: '#fbb315', label: 'Medium' },
    high: { icon: AlertTriangle, color: '#f18a59', label: 'High' },
    critical: { icon: OctagonAlert, color: '#dc3c3d', label: 'Critical' },
  }[severity]
  return <IconLabel {...look} />
}

export function TargetStatus({ status }: { status: 'up' | 'degraded' | 'down' }) {
  const look = {
    up: { icon: CheckCircle2, color: '#0aac23', label: 'Up' },
    degraded: { icon: AlertTriangle, color: '#fbb315', label: 'Degraded' },
    down: { icon: XCircle, color: '#dc3c3d', label: 'Down' },
  }[status]
  return <IconLabel {...look} />
}

export function ModuleLabel({ state }: { state: ModuleState }) {
  const look = {
    ok: { icon: CheckCircle2, color: '#0aac23', label: 'Working' },
    idle: { icon: CircleDashed, color: NEUTRAL, label: 'Ready' },
    off: { icon: CircleMinus, color: NEUTRAL, label: 'Off' },
    error: { icon: XCircle, color: '#dc3c3d', label: 'Problem' },
  }[state]
  return <IconLabel {...look} />
}
