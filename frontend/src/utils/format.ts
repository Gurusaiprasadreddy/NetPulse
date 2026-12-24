function scale(value: number, units: string[], step: number): string {
  let i = 0
  while (value >= step && i < units.length - 1) {
    value /= step
    i += 1
  }
  return `${value >= 100 || i === 0 ? Math.round(value) : Number(value.toFixed(1))} ${units[i]}`
}

export const formatBits = (bits: number) => scale(bits, ['bps', 'Kbps', 'Mbps', 'Gbps'], 1000)
export const formatBytes = (bytes: number) => scale(bytes, ['B', 'KB', 'MB', 'GB', 'TB'], 1000)
export const formatCount = (n: number) =>
  n < 10000 ? n.toLocaleString() : new Intl.NumberFormat('en', { notation: 'compact', maximumFractionDigits: 1 }).format(n)
export const formatMs = (ms: number | null) => (ms === null ? '–' : `${ms < 10 ? ms.toFixed(1) : Math.round(ms)} ms`)
const countryNames = new Intl.DisplayNames(['en'], { type: 'region' })

/** "Google, United States" from an owner such as "GOOGLE - Google LLC" and a country code. */
export function formatOwner(owner: string | null, country: string | null): string {
  let place: string | undefined
  try {
    place = country ? countryNames.of(country) : undefined
  } catch {
    place = country ?? undefined
  }
  return [owner?.split(' - ').pop(), place].filter(Boolean).join(', ')
}

export const formatTime = (value: string | number) =>
  new Date(typeof value === 'number' ? value * 1000 : value).toLocaleTimeString([], { hour12: false })
export const formatDateTime = (iso: string) =>
  new Date(iso).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })

export function formatDuration(seconds: number): string {
  const s = Math.max(0, Math.round(seconds))
  if (s < 60) return `${s}s`
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`
  return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`
}

export const endpoint = (ip: string | null, port: number | null) =>
  ip === null ? '–' : port === null ? ip : ip.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`
