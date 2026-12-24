import {
  Activity, Bell, BookOpen, HeartPulse, History, LayoutDashboard, ListTree, LogOut, Menu, Moon, Play, ServerCog, Share2, ShieldCheck,
  Square, Sun, Users, X, type LucideIcon,
} from 'lucide-react'
import { useEffect, useState, type ReactNode } from 'react'
import { DemoBadge, ErrorNote, SeverityLabel } from './components/common/ui'
import { AuthGate, useAuth } from './components/layout/AuthGate'
import { CaptureDialog } from './components/layout/CaptureDialog'
import { CaptureProvider, useCapture } from './hooks/capture'
import { LiveProvider, useLive } from './hooks/live'
import { useTheme } from './hooks/theme'
import { AlertsPage } from './pages/AlertsPage'
import { DetectionPage } from './pages/DetectionPage'
import { HealthPage } from './pages/HealthPage'
import { HistoryPage } from './pages/HistoryPage'
import { HostsPage } from './pages/HostsPage'
import { LearnPage } from './pages/LearnPage'
import { MapPage } from './pages/MapPage'
import { OverviewPage } from './pages/OverviewPage'
import { SystemPage } from './pages/SystemPage'
import { TrafficPage } from './pages/TrafficPage'
import { formatDuration } from './utils/format'

interface Page {
  path: string
  label: string
  icon: LucideIcon
  render: (id?: string) => ReactNode
}

const GROUPS: { name: string; pages: Page[] }[] = [
  {
    name: 'Monitor',
    pages: [
      { path: 'overview', label: 'Overview', icon: LayoutDashboard, render: () => <OverviewPage /> },
      { path: 'traffic', label: 'Traffic', icon: ListTree, render: () => <TrafficPage /> },
      { path: 'hosts', label: 'Hosts', icon: Users, render: (id) => <HostsPage ip={id} /> },
      { path: 'map', label: 'Network map', icon: Share2, render: () => <MapPage /> },
      { path: 'health', label: 'Network health', icon: HeartPulse, render: () => <HealthPage /> },
    ],
  },
  {
    name: 'Security',
    pages: [
      { path: 'alerts', label: 'Alerts', icon: Bell, render: () => <AlertsPage /> },
      { path: 'detection', label: 'Detection', icon: ShieldCheck, render: () => <DetectionPage /> },
    ],
  },
  {
    name: 'Manage',
    pages: [
      { path: 'history', label: 'History', icon: History, render: (id) => <HistoryPage id={id} /> },
      { path: 'system', label: 'System', icon: ServerCog, render: () => <SystemPage /> },
      { path: 'learn', label: 'Learn', icon: BookOpen, render: () => <LearnPage /> },
    ],
  },
]
const PAGES = GROUPS.flatMap((g) => g.pages)

function useRoute() {
  const read = () => window.location.hash.replace(/^#\/?/, '').split('/').map(decodeURIComponent)
  const [route, setRoute] = useState(read)
  useEffect(() => {
    const update = () => {
      setRoute(read())
      window.scrollTo(0, 0)
    }
    window.addEventListener('hashchange', update)
    return () => window.removeEventListener('hashchange', update)
  }, [])
  return route
}

function Toasts() {
  const { toasts, dismissToast } = useLive()
  return (
    <div className="fixed bottom-4 right-4 z-30 w-80 max-w-[calc(100vw-2rem)] space-y-2" role="status" aria-live="polite">
      {toasts.map((a) => (
        <div key={a.id} className="rounded-lg border border-line bg-raised p-3 shadow-lg">
          <div className="flex items-center justify-between">
            <SeverityLabel severity={a.severity} />
            <button type="button" className="icon-btn !h-6 !w-6" aria-label="Dismiss" onClick={() => dismissToast(a.id)}>
              <X className="h-4 w-4" />
            </button>
          </div>
          <a href="#/alerts" className="mt-1 block break-words text-sm hover:underline">{a.summary}</a>
        </div>
      ))}
    </div>
  )
}

function Sidebar({ current, open, onClose }: { current: Page; open: boolean; onClose: () => void }) {
  const { openAlerts, connected } = useLive()
  return (
    <>
      {open && <button type="button" aria-label="Close menu" className="fixed inset-0 z-20 bg-black/50 lg:hidden" onClick={onClose} />}
      <aside className={`fixed inset-y-0 left-0 z-20 flex w-56 flex-col border-r border-line bg-surface lg:visible lg:translate-x-0 ${open ? '' : 'invisible -translate-x-full'}`}>
        <a href="#/overview" className="flex h-14 shrink-0 items-center gap-2.5 border-b border-line px-4" onClick={onClose}>
          <span className="flex h-7 w-7 items-center justify-center rounded-md bg-accent text-white"><Activity className="h-4 w-4" aria-hidden /></span>
          <span className="font-semibold">NetPulse</span>
        </a>
        <nav aria-label="Pages" className="flex-1 space-y-5 overflow-y-auto px-2 py-4">
          {GROUPS.map((group) => (
            <div key={group.name}>
              <p className="mb-1 px-3 text-xs text-muted">{group.name}</p>
              {group.pages.map(({ path, label, icon: Icon }) => {
                const active = current.path === path
                return (
                  <a key={path} href={`#/${path}`} aria-current={active ? 'page' : undefined} onClick={onClose}
                    className={`flex items-center gap-2.5 rounded-md px-3 py-1.5 text-sm ${active ? 'bg-accent/15 font-medium text-ink' : 'text-muted hover:bg-raised hover:text-ink'}`}>
                    <Icon className={`h-4 w-4 ${active ? 'text-link' : ''}`} aria-hidden />
                    {label}
                    {path === 'alerts' && openAlerts > 0 && (
                      <span className="ml-auto rounded-full bg-[#c93435] px-1.5 text-xs font-medium leading-5 text-white">
                        {openAlerts > 99 ? '99+' : openAlerts}
                      </span>
                    )}
                  </a>
                )
              })}
            </div>
          ))}
        </nav>
        <p className="flex items-center gap-2 border-t border-line px-5 py-3 text-xs text-muted">
          <span className={`h-2 w-2 rounded-full ${connected ? 'bg-[#0aac23]' : 'bg-[#dc3c3d]'}`} aria-hidden />
          {connected ? 'Backend connected' : 'Backend offline'}
        </p>
      </aside>
    </>
  )
}

function TopBar({ title, onMenu }: { title: string; onMenu: () => void }) {
  const { status, snapshot, connected } = useLive()
  const { openDialog, stop, demo, busy } = useCapture()
  const { name, toggle } = useTheme()
  const { required, logout } = useAuth()
  const running = status?.running
  const elapsed = status?.started_at && snapshot ? (Date.parse(snapshot.time) - Date.parse(status.started_at)) / 1000 : 0
  return (
    <header className="sticky top-0 z-10 flex h-14 items-center gap-2 border-b border-line bg-surface px-4 lg:px-6">
      <button type="button" className="icon-btn lg:hidden" aria-label="Open menu" onClick={onMenu}><Menu className="h-5 w-5" /></button>
      <h1 className="mr-auto truncate text-base font-semibold">{title}</h1>
      {running ? (
        <>
          <div className="hidden min-w-0 items-center gap-2 text-sm sm:flex">
            <span className="live-dot h-2 w-2 shrink-0 rounded-full bg-[#0aac23]" aria-hidden />
            <span className="truncate">{status.mode === 'sample' ? 'Monitoring' : `Capturing ${status.interface}`}</span>
            {status.mode === 'sample' && <DemoBadge />}
            <span className="w-16 tabular-nums text-muted">{formatDuration(elapsed)}</span>
          </div>
          <button type="button" className="btn" disabled={busy} onClick={() => void stop()}><Square className="h-3.5 w-3.5" aria-hidden /> Stop</button>
        </>
      ) : (
        <>
          <button type="button" className="btn hidden sm:inline-flex" disabled={busy || !connected} onClick={() => void demo()}>Run demo</button>
          <button type="button" className="btn btn-primary" disabled={busy || !connected} onClick={openDialog}><Play className="h-3.5 w-3.5" aria-hidden /> Start capture</button>
        </>
      )}
      <button type="button" className="icon-btn" onClick={toggle} aria-label={name === 'dark' ? 'Use light theme' : 'Use dark theme'}>
        {name === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
      </button>
      {required && (
        <button type="button" className="icon-btn" onClick={() => void logout()} aria-label="Sign out"><LogOut className="h-4 w-4" /></button>
      )}
    </header>
  )
}

function Shell() {
  const { connected, status, error, dismissError } = useLive()
  const capture = useCapture()
  const [path, id] = useRoute()
  const [menuOpen, setMenuOpen] = useState(false)
  const page = PAGES.find((p) => p.path === (path === 'model' ? 'detection' : path)) ?? PAGES[0]
  useEffect(() => {
    document.title = `${page.label} | NetPulse`
  }, [page])

  return (
    <div className="min-h-screen lg:pl-56">
      <Sidebar current={page} open={menuOpen} onClose={() => setMenuOpen(false)} />
      <TopBar title={page.label} onMenu={() => setMenuOpen(true)} />
      <main className="mx-auto w-full max-w-[1600px] space-y-4 p-4 lg:p-6">
        {!connected && <ErrorNote>Not connected to the NetPulse backend. Retrying…</ErrorNote>}
        {error && (
          <div className="flex items-start gap-2">
            <div className="flex-1"><ErrorNote>Monitoring stopped: {error}</ErrorNote></div>
            <button type="button" className="btn" onClick={dismissError}>Dismiss</button>
          </div>
        )}
        {capture.error && !capture.dialogOpen && <ErrorNote>{capture.error}</ErrorNote>}
        {status?.running && status.storage_error && <ErrorNote>{status.storage_error}</ErrorNote>}
        {page.render(id)}
      </main>
      <CaptureDialog />
      <Toasts />
    </div>
  )
}

export default function App() {
  return (
    <AuthGate>
      <LiveProvider>
        <CaptureProvider>
          <Shell />
        </CaptureProvider>
      </LiveProvider>
    </AuthGate>
  )
}
