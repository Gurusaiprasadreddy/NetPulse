import { createContext, useContext, useLayoutEffect, useMemo, useState, type ReactNode } from 'react'
import { CHART_THEMES, type ChartTheme, type ThemeName } from '../components/charts/theme'

interface ThemeState {
  name: ThemeName
  chart: ChartTheme
  toggle: () => void
}

const ThemeContext = createContext<ThemeState | null>(null)

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [name, setName] = useState<ThemeName>(() =>
    localStorage.getItem('netpulse-theme') === 'light' ? 'light' : 'dark',
  )
  useLayoutEffect(() => {
    document.documentElement.dataset.theme = name
    localStorage.setItem('netpulse-theme', name)
  }, [name])
  const value = useMemo(
    () => ({ name, chart: CHART_THEMES[name], toggle: () => setName((n) => (n === 'dark' ? 'light' : 'dark')) }),
    [name],
  )
  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>
}

export function useTheme(): ThemeState {
  const value = useContext(ThemeContext)
  if (!value) throw new Error('useTheme must be used inside ThemeProvider')
  return value
}
