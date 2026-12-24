import { act, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import App from '../App'
import { ThemeProvider } from '../hooks/theme'
import { alert, fakeBackend, idle, running, snapshot } from './backend'

const open = (hash = '') => {
  window.location.hash = hash
  render(<ThemeProvider><App /></ThemeProvider>)
}
const topBar = () => within(screen.getByRole('banner'))

describe('capture', () => {
  it('offers three ways to start and switches to live figures', async () => {
    const backend = fakeBackend({ 'POST /capture/demo': running })
    open()
    expect(await screen.findByRole('heading', { name: 'Watch your network' })).toBeVisible()
    await userEvent.click(topBar().getByRole('button', { name: 'Run demo' }))
    act(() => backend.push('snapshot', snapshot(running)))
    expect(await screen.findByText('1 Mbps')).toBeVisible()
    expect(screen.getByRole('img', { name: /Download and upload/ })).toBeVisible()
    expect(topBar().getByText('Demo data')).toBeInTheDocument()
    expect(topBar().getByRole('button', { name: 'Stop' })).toBeEnabled()
  })

  it('starts on the chosen interface with the chosen filter', async () => {
    let sent: unknown
    fakeBackend({
      'GET /capture/interfaces': {
        interfaces: [
          { name: 'Wi-Fi', description: 'Adapter', ips: ['10.0.0.5'], is_loopback: false, is_up: true },
          { name: 'Loopback', description: 'Npcap', ips: ['127.0.0.1'], is_loopback: true, is_up: true },
          { name: 'Local Area Connection* 1', description: 'Wi-Fi Direct', ips: ['169.254.1.1'], is_loopback: false, is_up: false },
        ],
        filter_presets: { dns_only: 'port 53' },
      },
      'POST /capture/start': (init?: RequestInit) => {
        sent = JSON.parse(init!.body as string)
        return { body: { ...running, mode: 'live', interface: 'Loopback' } }
      },
    })
    open()
    await userEvent.click((await screen.findAllByRole('button', { name: 'Start capture' }))[0])
    const dialog = within(screen.getByRole('dialog'))
    expect(await dialog.findByRole('radio', { name: /Wi-Fi/ })).toBeChecked()
    expect(dialog.queryByRole('radio', { name: /Local Area/ })).not.toBeInTheDocument()
    expect(dialog.getByText('1 not connected')).toBeVisible()
    await userEvent.click(dialog.getByRole('radio', { name: /Loopback/ }))
    await userEvent.selectOptions(dialog.getByRole('combobox'), 'DNS only')
    await userEvent.click(dialog.getByRole('button', { name: 'Start capture' }))
    await waitFor(() => expect(sent).toEqual({ interface: 'Loopback', bpf_filter: 'port 53' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
  })

  it('gives advice when a live capture stays empty', async () => {
    const live = { ...running, mode: 'live' as const, interface: 'Ethernet' }
    const backend = fakeBackend({}, live)
    open()
    await screen.findByText('1 Mbps')
    const empty = (time: string) => ({ ...snapshot(live), time, timeline: [], totals: { packets: 0, bytes: 0 } })
    act(() => backend.push('snapshot', empty('2026-01-01T10:00:05Z')))
    expect(await screen.findByText('Waiting for packets…')).toBeVisible()
    act(() => backend.push('snapshot', empty('2026-01-01T10:00:15Z')))
    expect(await screen.findByText(/No packets on “Ethernet” yet/)).toBeVisible()
  })

  it('shows why a capture could not start', async () => {
    fakeBackend({ 'POST /capture/demo': () => ({ status: 409, body: { detail: 'Already running.' } }) })
    open()
    await screen.findByRole('heading', { name: 'Try the demo' })
    await userEvent.click(topBar().getByRole('button', { name: 'Run demo' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Already running.')
  })
})

describe('alerts', () => {
  it('pops up a live alert and counts it in the menu', async () => {
    let list: unknown = { alerts: [], open_count: 0 }
    const backend = fakeBackend({ 'GET /alerts': () => ({ body: list }) }, running)
    open()
    await screen.findByText('1 Mbps')
    list = { alerts: [alert], open_count: 1 }
    act(() => backend.push('alert', alert))
    expect(within(screen.getByRole('status')).getByText(alert.summary)).toBeVisible()
    expect(await screen.findByRole('link', { name: /Alerts\s*1/ })).toBeVisible()
    await userEvent.click(screen.getByRole('button', { name: 'Dismiss' }))
    expect(within(screen.getByRole('status')).queryByText(alert.summary)).not.toBeInTheDocument()
  })

  it('acknowledges an alert', async () => {
    let status = 'open'
    fakeBackend({
      'GET /alerts': () => ({ body: { alerts: status === 'open' ? [alert] : [], open_count: 0 } }),
      'PATCH /alerts/a1': (init?: RequestInit) => {
        status = JSON.parse(init!.body as string).status
        return { body: alert }
      },
    })
    open('#/alerts')
    await userEvent.click(await screen.findByRole('button', { name: 'Acknowledge' }))
    expect(await screen.findByText('No alerts match these filters')).toBeVisible()
    expect(status).toBe('acknowledged')
  })
})

describe('hosts', () => {
  it('lists owners and filters by them', async () => {
    const host = { packets: 5, sent: 1, received: 2, first_seen: '2026-01-01T10:00:00Z', last_seen: '2026-01-01T10:00:00Z', apps: ['HTTPS'] }
    fakeBackend({
      'GET /analytics/hosts': {
        total: 2, owners_available: true,
        hosts: [
          { ...host, ip: '8.8.8.8', scope: 'internet', country: 'US', owner: 'GOOGLE - Google LLC' },
          { ...host, ip: '192.168.1.1', scope: 'local_network', country: null, owner: null },
        ],
      },
    })
    open('#/hosts')
    expect(await screen.findByText('Google LLC, United States')).toBeVisible()
    await userEvent.type(screen.getByRole('textbox', { name: 'Search hosts' }), 'google')
    expect(screen.queryByText('192.168.1.1')).not.toBeInTheDocument()
    expect(screen.getByText('8.8.8.8')).toBeVisible()
  })
})

describe('login', () => {
  it('asks for the password first and opens the dashboard afterwards', async () => {
    const backend = fakeBackend({
      'GET /auth/status': { required: true, signed_in: false },
      'POST /auth/login': (init?: RequestInit) =>
        JSON.parse(init!.body as string).password === 'right' ? { status: 204 } : { status: 401, body: { detail: 'Wrong password' } },
      'POST /auth/logout': () => ({ status: 204 }),
    })
    open()
    const field = await screen.findByLabelText('Password')
    expect(backend.calls).toEqual(['GET /auth/status'])
    await userEvent.type(field, 'wrong{Enter}')
    expect(await screen.findByRole('alert')).toHaveTextContent('Wrong password')
    await userEvent.type(field, 'right{Enter}')
    expect(await screen.findByRole('navigation', { name: 'Pages' })).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Sign out' }))
    expect(await screen.findByLabelText('Password')).toBeVisible()
  })

  it('returns to the login page when the session has expired', async () => {
    fakeBackend({ 'GET /sessions': () => ({ status: 401, body: { detail: 'Please sign in' } }) })
    open('#/history')
    expect(await screen.findByLabelText('Password')).toBeVisible()
  })
})

describe('pages', () => {
  it.each(['traffic', 'map', 'learn', 'nonsense'])('opens #/%s without data', async (page) => {
    fakeBackend({}, idle)
    open(`#/${page}`)
    expect(await screen.findByRole('heading', { level: 1 })).toBeVisible()
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  })

  it('remembers the theme', async () => {
    fakeBackend()
    open()
    await userEvent.click(await screen.findByRole('button', { name: 'Use light theme' }))
    expect(document.documentElement.dataset.theme).toBe('light')
    expect(localStorage.getItem('netpulse-theme')).toBe('light')
  })
})
