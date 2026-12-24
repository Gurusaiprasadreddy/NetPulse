import '@testing-library/jest-dom/vitest'
import { cleanup } from '@testing-library/react'
import { afterEach, beforeEach, vi } from 'vitest'

// jsdom has no canvas, so charts are replaced by their label
vi.mock('react-chartjs-2', async () => {
  const { createElement } = await import('react')
  return { Line: (props: { 'aria-label': string }) => createElement('div', { role: 'img', 'aria-label': props['aria-label'] }) }
})

beforeEach(() => {
  window.scrollTo = vi.fn() as unknown as typeof window.scrollTo
  HTMLDialogElement.prototype.showModal = function () { this.open = true }
  HTMLDialogElement.prototype.close = function () { this.open = false }
})

afterEach(() => {
  cleanup()
  localStorage.clear()
  window.location.hash = ''
  vi.unstubAllGlobals()
})
