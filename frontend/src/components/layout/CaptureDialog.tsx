import { X } from 'lucide-react'
import { type FormEvent, useEffect, useRef, useState } from 'react'
import { useCapture } from '../../hooks/capture'
import { api } from '../../services/api'
import type { InterfaceList } from '../../types/api'
import { ErrorNote } from '../common/ui'

const FILTER_LABELS: Record<string, string> = {
  all_ip: 'IP traffic only', tcp_only: 'TCP only', udp_only: 'UDP only', dns_only: 'DNS only', icmp_only: 'ICMP (ping) only',
}

export function CaptureDialog() {
  const { dialogOpen, closeDialog, start, busy, error } = useCapture()
  const ref = useRef<HTMLDialogElement>(null)
  const [options, setOptions] = useState<InterfaceList | null>(null)
  const [chosen, setChosen] = useState('')
  const [filter, setFilter] = useState('')
  const [loadError, setLoadError] = useState<string | null>(null)

  useEffect(() => {
    if (!dialogOpen) {
      ref.current?.close()
      return
    }
    ref.current?.showModal()
    setLoadError(null)
    api
      .interfaces()
      .then((list) => {
        setOptions(list)
        const usable = list.interfaces.filter((i) => i.is_up)
        setChosen((old) => (usable.some((i) => i.name === old) ? old : (usable[0]?.name ?? '')))
      })
      .catch((e: Error) => setLoadError(e.message))
  }, [dialogOpen])

  const connected = options?.interfaces.filter((i) => i.is_up) ?? []
  const disconnected = options?.interfaces.filter((i) => !i.is_up) ?? []

  const submit = (e: FormEvent) => {
    e.preventDefault()
    void start(chosen, filter)
  }

  return (
    <dialog ref={ref} onClose={closeDialog} aria-labelledby="capture-title"
      className="w-[30rem] max-w-[calc(100vw-2rem)] rounded-lg border border-line bg-surface p-0 text-ink shadow-xl">
      <form onSubmit={submit}>
        <div className="flex items-center justify-between border-b border-line px-5 py-3">
          <h2 id="capture-title" className="font-semibold">Start live capture</h2>
          <button type="button" className="icon-btn" aria-label="Close" onClick={closeDialog}><X className="h-4 w-4" /></button>
        </div>
        <div className="space-y-4 p-5">
          <fieldset>
            <legend className="mb-2 text-sm font-medium">Network interface</legend>
            <div className="max-h-64 space-y-1.5 overflow-y-auto">
              {connected.map((i) => (
                <label key={i.name} className={`flex cursor-pointer items-start gap-3 rounded-md border px-3 py-2 ${chosen === i.name ? 'border-accent bg-accent/10' : 'border-line hover:bg-raised'}`}>
                  <input type="radio" name="interface" className="mt-1" value={i.name} checked={chosen === i.name} onChange={() => setChosen(i.name)} />
                  <span className="min-w-0 text-sm">
                    <span className="block font-medium">{i.is_loopback ? 'Loopback (this computer only)' : i.name}</span>
                    <span className="block truncate text-xs text-muted">{i.ips.find((ip) => ip.includes('.')) ?? i.ips[0]}, {i.description}</span>
                  </span>
                </label>
              ))}
              {!options && !loadError && <p className="py-4 text-sm text-muted">Looking for interfaces…</p>}
              {options && connected.length === 0 && (
                <p className="py-4 text-sm text-muted">
                  {disconnected.length ? 'No interface is connected. Connect to Wi-Fi or plug in a cable.' : 'No interface found. Is Npcap installed?'}
                </p>
              )}
            </div>
            {disconnected.length > 0 && (
              <details className="mt-2 text-xs text-muted">
                <summary className="cursor-pointer">{disconnected.length} not connected</summary>
                <ul className="mt-2 space-y-1">
                  {disconnected.map((i) => <li key={i.name}><span className="font-medium text-ink">{i.name}</span>, {i.description}</li>)}
                </ul>
                <p className="mt-2">
                  No traffic passes through these, so there is nothing to capture. Windows creates “Wi-Fi Direct” adapters for
                  features such as Mobile hotspot. They appear above once they are in use.
                </p>
              </details>
            )}
          </fieldset>
          <label className="block text-sm font-medium">
            Traffic to capture
            <select className="field mt-2 block w-full font-normal" value={filter} onChange={(e) => setFilter(e.target.value)}>
              <option value="">All traffic</option>
              {Object.entries(options?.filter_presets ?? {}).map(([key, bpf]) => (
                <option key={key} value={bpf}>{FILTER_LABELS[key] ?? key}</option>
              ))}
            </select>
          </label>
          {(error || loadError) && <ErrorNote>{error ?? loadError}</ErrorNote>}
          <p className="text-xs text-muted">Only monitor networks you own or have permission to monitor.</p>
        </div>
        <div className="flex justify-end gap-2 border-t border-line px-5 py-3">
          <button type="button" className="btn" onClick={closeDialog}>Cancel</button>
          <button className="btn btn-primary" disabled={busy || !chosen}>{busy ? 'Starting…' : 'Start capture'}</button>
        </div>
      </form>
    </dialog>
  )
}
