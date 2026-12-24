import type { HostScope, Protocol } from '../../types/api'

export type ThemeName = 'dark' | 'light'

export interface ChartTheme {
  protocols: Record<Protocol, string>
  download: string
  upload: string
  single: string
  scopes: Record<HostScope, string>
  surface: string
  raised: string
  grid: string
  axis: string
  muted: string
  ink: string
  edge: string
}

// Both sets are checked for colour-blind separation on their own surface colour.
export const CHART_THEMES: Record<ThemeName, ChartTheme> = {
  dark: {
    protocols: { TCP: '#338ced', UDP: '#e76624', DNS: '#00a888', ICMP: '#d28e05', OTHER: '#6b7686' },
    download: '#9887ef',
    upload: '#e24d8b',
    single: '#338ced',
    scopes: { this_computer: '#338ced', local_network: '#00a888', internet: '#e76624', group: '#6b7686' },
    surface: '#141a24',
    raised: '#1d2532',
    grid: '#2a3443',
    axis: '#45526a',
    muted: '#97a3b4',
    ink: '#e6eaf1',
    edge: '#45526a',
  },
  light: {
    protocols: { TCP: '#257de0', UDP: '#f47230', DNS: '#00b894', ICMP: '#f2a600', OTHER: '#8d97a5' },
    download: '#6a4ce2',
    upload: '#ee7fac',
    single: '#257de0',
    scopes: { this_computer: '#257de0', local_network: '#00b894', internet: '#f47230', group: '#8d97a5' },
    surface: '#ffffff',
    raised: '#ffffff',
    grid: '#e6eaef',
    axis: '#bcc5d0',
    muted: '#566375',
    ink: '#18212e',
    edge: '#bcc5d0',
  },
}
export const PROTOCOLS: Protocol[] = ['TCP', 'UDP', 'DNS', 'ICMP', 'OTHER']
