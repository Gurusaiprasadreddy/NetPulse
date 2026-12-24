import { drag } from 'd3-drag'
import { forceCenter, forceCollide, forceLink, forceManyBody, forceSimulation, forceX, forceY, type SimulationNodeDatum } from 'd3-force'
import { select } from 'd3-selection'
import { useEffect, useRef } from 'react'
import type { Conversation, HostScope, Talker } from '../../types/api'
import { formatBytes } from '../../utils/format'
import { useTheme } from '../../hooks/theme'
import { SCOPE_LABELS } from '../common/ui'

interface Node extends SimulationNodeDatum {
  id: string
  bytes: number
  kind: HostScope
}
interface Link {
  id: string
  source: Node
  target: Node
  bytes: number
}
const WIDTH = 900
const HEIGHT = 480

function scopeOf(ip: string, talkers: Map<string, Talker>, demo: boolean): HostScope {
  const known = talkers.get(ip)
  if (known?.is_local) return 'this_computer'
  if (/^(22[4-9]|23\d)\.|^255\.255\.255\.255$|^ff/i.test(ip)) return 'group'
  // Demo "internet" servers use reserved documentation addresses, which count as private
  if (demo) return ip.startsWith('192.168.') ? 'local_network' : 'internet'
  if (known) return known.is_private ? 'local_network' : 'internet'
  return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|127\.|f[cd]|fe80|::1)/i.test(ip) ? 'local_network' : 'internet'
}

/** D3 force layout: circles are hosts, lines are conversations, thicker means more data. */
export function NetworkGraph({ conversations, talkers, demo }: {
  conversations: Conversation[]
  talkers: Talker[]
  demo: boolean
}) {
  const { chart } = useTheme()
  const svgRef = useRef<SVGSVGElement>(null)
  const nodesRef = useRef(new Map<string, Node>())
  const simRef = useRef(forceSimulation<Node>())

  useEffect(() => {
    const sim = simRef.current
    sim
      .force('charge', forceManyBody().strength(-420))
      .force('center', forceCenter(WIDTH / 2, HEIGHT / 2).strength(0.1))
      .force('x', forceX(WIDTH / 2).strength(0.05))
      .force('y', forceY(HEIGHT / 2).strength(0.1))
      .force('collide', forceCollide(30))
      .on('tick', () => {
        const svg = select(svgRef.current)
        const clamp = (v: number | undefined, max: number) => Math.max(24, Math.min(max - 24, v ?? max / 2))
        svg.selectAll<SVGLineElement, Link>('line')
          .attr('x1', (d) => clamp(d.source.x, WIDTH)).attr('y1', (d) => clamp(d.source.y, HEIGHT))
          .attr('x2', (d) => clamp(d.target.x, WIDTH)).attr('y2', (d) => clamp(d.target.y, HEIGHT))
        svg.selectAll<SVGGElement, Node>('g.node')
          .attr('transform', (d) => `translate(${clamp(d.x, WIDTH)},${clamp(d.y, HEIGHT)})`)
      })
    return () => {
      sim.stop()
    }
  }, [])

  useEffect(() => {
    const sim = simRef.current
    const talkerMap = new Map(talkers.map((t) => [t.ip, t]))
    const bytes = new Map<string, number>()
    for (const c of conversations) {
      bytes.set(c.a, (bytes.get(c.a) ?? 0) + c.bytes)
      bytes.set(c.b, (bytes.get(c.b) ?? 0) + c.bytes)
    }
    const known = nodesRef.current
    const before = known.size
    let changed = false
    for (const id of known.keys()) if (!bytes.has(id)) changed = known.delete(id) || changed
    for (const [id, size] of bytes) {
      const kind = scopeOf(id, talkerMap, demo)
      const node = known.get(id)
      if (node) Object.assign(node, { bytes: size, kind })
      else known.set(id, { id, bytes: size, kind })
    }
    changed ||= known.size !== before
    const nodes = [...known.values()]
    const links: Link[] = conversations.map((c) => ({
      id: `${c.a}|${c.b}`, source: known.get(c.a)!, target: known.get(c.b)!, bytes: c.bytes,
    }))
    const maxBytes = Math.max(...links.map((l) => l.bytes), 1)
    const radius = (n: Node) => 7 + 11 * Math.sqrt(n.bytes / Math.max(...bytes.values(), 1))

    const svg = select(svgRef.current)
    const line = svg.select('g.links').selectAll<SVGLineElement, Link>('line').data(links, (d) => d.id)
    line.exit().remove()
    const lines = line.enter().append('line').merge(line).attr('stroke', chart.edge)
      .attr('stroke-width', (d) => 1 + 3 * Math.sqrt(d.bytes / maxBytes))
    lines.selectAll('title').remove()
    lines.append('title').text((d) => `${d.source.id} and ${d.target.id}: ${formatBytes(d.bytes)}`)

    const node = svg.select('g.nodes').selectAll<SVGGElement, Node>('g.node').data(nodes, (d) => d.id)
    node.exit().remove()
    const entered = node.enter().append('g').attr('class', 'node').style('cursor', 'grab')
    entered.append('circle').attr('stroke-width', 2)
    entered.append('text').attr('text-anchor', 'middle').attr('font-size', 11).attr('stroke-width', 3).attr('paint-order', 'stroke')
    entered.append('title')
    entered.call(
      drag<SVGGElement, Node>()
        .on('start', (e, d) => { sim.alphaTarget(0.2).restart(); d.fx = e.x; d.fy = e.y })
        .on('drag', (e, d) => { d.fx = e.x; d.fy = e.y })
        .on('end', (_, d) => { sim.alphaTarget(0); d.fx = null; d.fy = null }),
    )
    const all = entered.merge(node)
    all.select('circle').attr('r', radius).attr('stroke', chart.surface).attr('fill', (d) => chart.scopes[d.kind])
    all.select('text').attr('fill', chart.ink).attr('stroke', chart.surface).attr('dy', (d) => radius(d) + 13).text((d) => d.id)
    all.select('title').text((d) => `${d.id} (${SCOPE_LABELS[d.kind]}): ${formatBytes(d.bytes)}`)

    sim.nodes(nodes).force('link', forceLink<Node, Link>(links).id((d) => d.id).distance(110).strength(0.3))
    if (changed) sim.alpha(0.5).restart()
  }, [conversations, talkers, demo, chart])

  return (
    <svg ref={svgRef} viewBox={`0 0 ${WIDTH} ${HEIGHT}`} className="w-full" role="img"
      aria-label="Graph of hosts and their conversations. The table below lists the same data.">
      <g className="links" />
      <g className="nodes" />
    </svg>
  )
}
