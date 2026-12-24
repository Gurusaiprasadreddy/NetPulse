import { expect, it } from 'vitest'
import { endpoint, formatBits, formatBytes, formatDuration, formatMs, formatOwner } from '../utils/format'

it('formats sizes and rates', () => {
  expect(formatBits(0)).toBe('0 bps')
  expect(formatBits(1_500_000)).toBe('1.5 Mbps')
  expect(formatBits(40_000_000)).toBe('40 Mbps')
  expect(formatBytes(999)).toBe('999 B')
  expect(formatBytes(250_000)).toBe('250 KB')
})

it('formats times', () => {
  expect(formatMs(null)).toBe('–')
  expect(formatMs(3.14)).toBe('3.1 ms')
  expect(formatDuration(59)).toBe('59s')
  expect(formatDuration(3700)).toBe('1h 1m')
})

it('formats addresses and owners', () => {
  expect(endpoint('10.0.0.1', 80)).toBe('10.0.0.1:80')
  expect(endpoint('fe80::1', 80)).toBe('[fe80::1]:80')
  expect(endpoint(null, null)).toBe('–')
  expect(formatOwner('GOOGLE - Google LLC', 'US')).toBe('Google LLC, United States')
  expect(formatOwner('CLOUDFLARENET', null)).toBe('CLOUDFLARENET')
  expect(formatOwner(null, null)).toBe('')
})
