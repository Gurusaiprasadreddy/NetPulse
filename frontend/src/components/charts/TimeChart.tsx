import {
  CategoryScale, Chart, Filler, LinearScale, LineController, LineElement, PointElement, Tooltip,
  type ChartOptions, type Plugin,
} from 'chart.js'
import { useMemo } from 'react'
import { Line } from 'react-chartjs-2'
import { useTheme } from '../../hooks/theme'

const crosshair: Plugin<'line'> = {
  id: 'crosshair',
  afterDatasetsDraw(chart) {
    const active = chart.tooltip?.getActiveElements()[0]
    if (!active) return
    const { ctx, chartArea } = chart
    ctx.save()
    ctx.strokeStyle = String(chart.options.color)
    ctx.lineWidth = 1
    ctx.beginPath()
    ctx.moveTo(active.element.x, chartArea.top)
    ctx.lineTo(active.element.x, chartArea.bottom)
    ctx.stroke()
    ctx.restore()
  },
}

Chart.register(CategoryScale, LinearScale, LineController, LineElement, PointElement, Filler, Tooltip, crosshair)

export interface Series {
  name: string
  color: string
  values: (number | null)[]
}

export function Legend({ items }: { items: { name: string; color: string }[] }) {
  return (
    <ul className="mb-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted">
      {items.map((s) => (
        <li key={s.name} className="flex items-center gap-1.5">
          <span className="h-0.5 w-3.5 rounded" style={{ background: s.color }} />
          {s.name}
        </li>
      ))}
    </ul>
  )
}

/** Tiny trend line without axes, for summary tiles. The tile itself shows the current value. */
export function Sparkline({ values, color }: { values: number[]; color: string }) {
  const max = Math.max(...values, 1)
  const points = values.map((v, i) => `${(i / Math.max(values.length - 1, 1)) * 100},${27 - (v / max) * 25}`)
  return (
    <svg viewBox="0 0 100 28" preserveAspectRatio="none" className="h-7 w-full" aria-hidden>
      <polygon points={`0,28 ${points.join(' ')} 100,28`} fill={color} opacity={0.12} />
      <polyline points={points.join(' ')} fill="none" stroke={color} strokeWidth={1.5} vectorEffect="non-scaling-stroke" strokeLinejoin="round" />
    </svg>
  )
}

export function TimeChart({ label, labels, series, format, stacked = false, height = 220 }: {
  label: string
  labels: string[]
  series: Series[]
  format: (value: number) => string
  stacked?: boolean
  height?: number
}) {
  const { chart: theme } = useTheme()
  const options = useMemo<ChartOptions<'line'>>(
    () => ({
      animation: false,
      color: theme.muted,
      responsive: true,
      maintainAspectRatio: false,
      interaction: { mode: 'index', intersect: false },
      scales: {
        x: {
          grid: { display: false },
          border: { color: theme.axis },
          ticks: { color: theme.muted, maxTicksLimit: 6, maxRotation: 0, font: { size: 11 } },
        },
        y: {
          beginAtZero: true,
          stacked,
          grid: { color: theme.grid },
          border: { display: false },
          ticks: { color: theme.muted, maxTicksLimit: 5, font: { size: 11 }, callback: (v) => format(Number(v)) },
        },
      },
      plugins: {
        tooltip: {
          backgroundColor: theme.raised,
          borderColor: theme.axis,
          borderWidth: 1,
          titleColor: theme.muted,
          bodyColor: theme.ink,
          titleFont: { weight: 'normal' },
          boxWidth: 12,
          boxHeight: 2,
          callbacks: { label: (item) => ` ${format(item.parsed.y ?? 0)}  ${item.dataset.label}` },
        },
      },
    }),
    [format, stacked, theme],
  )
  const data = {
    labels,
    datasets: series.map((s, i) => ({
      label: s.name,
      data: s.values,
      borderColor: s.color,
      backgroundColor: s.color + (stacked ? '59' : '1a'),
      fill: stacked ? (i === 0 ? 'origin' : '-1') : series.length === 1,
      borderWidth: 2,
      borderJoinStyle: 'round' as const,
      // A value with gaps on both sides has no line, so draw it as a dot
      pointRadius: s.values.map((v, k) => (v !== null && s.values[k - 1] == null && s.values[k + 1] == null ? 4 : 0)),
      pointHoverRadius: 4,
      pointBackgroundColor: s.color,
    })),
  }
  return (
    <div>
      {series.length > 1 && <Legend items={series} />}
      <div style={{ height }}>
        <Line data={data} options={options} role="img" aria-label={label} />
      </div>
    </div>
  )
}
