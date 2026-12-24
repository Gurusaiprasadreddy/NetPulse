import type { Alert } from '../types/api'

const KEY = 'netpulse-desktop-alerts'
export const notificationsSupported = 'Notification' in window

export const desktopAlertsEnabled = () =>
  notificationsSupported && Notification.permission === 'granted' && localStorage.getItem(KEY) === 'on'

/** Returns whether desktop alerts are on afterwards; false if the browser refused permission. */
export async function setDesktopAlerts(on: boolean): Promise<boolean> {
  if (on && (await Notification.requestPermission()) !== 'granted') return false
  localStorage.setItem(KEY, on ? 'on' : 'off')
  return on
}

/** Only while the dashboard is in the background: in front, the pop-up on the page is enough. */
export function notifyDesktop(alert: Alert) {
  if (!document.hidden || alert.severity === 'low' || !desktopAlertsEnabled()) return
  const notification = new Notification(`NetPulse: ${alert.severity} alert`, { body: alert.summary, tag: alert.rule })
  notification.onclick = () => {
    window.focus()
    window.location.hash = '#/alerts'
    notification.close()
  }
}
