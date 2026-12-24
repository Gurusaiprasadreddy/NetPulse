import { Intro } from '../components/common/ui'
import { useLive } from '../hooks/live'
import type { Snapshot } from '../types/api'
import { formatBits, formatCount, formatMs } from '../utils/format'

interface Topic {
  title: string
  idea: string
  detail: string
  see: string
  link: string
  live?: (s: Snapshot) => string
}

const TOPICS: Topic[] = [
  {
    title: 'Packets and IP addresses',
    idea: 'Data travels in small pieces called packets. Each carries a source and a destination IP address, like a letter with sender and recipient.',
    detail: 'Addresses starting with 192.168, 10 or 172.16–31 are private: they only work inside your network. Your router swaps them for its public address (NAT).',
    see: 'Source and destination columns', link: '#/traffic',
    live: (s) => `${formatCount(s.totals.packets)} packets seen in this session`,
  },
  {
    title: 'OSI layers',
    idea: 'Each packet is an envelope inside an envelope: Ethernet (layer 2), then IP (layer 3), then TCP or UDP (layer 4), then the application such as DNS or HTTP (layer 7).',
    detail: 'NetPulse opens the envelopes in exactly this order in protocols/fast_parser.py. It reads the headers and throws the contents away.',
    see: 'Protocol (layer 4) and Application (layer 7) columns', link: '#/traffic',
  },
  {
    title: 'TCP and UDP',
    idea: 'TCP confirms delivery and resends what is lost, so web pages and files arrive complete. UDP just sends, which is faster and suits calls, games and DNS.',
    detail: 'Modern browsers also use QUIC, which runs on UDP port 443 and adds reliability itself.',
    see: 'Protocol mix', link: '#/overview',
    live: (s) => `Last minute: ${formatCount(s.protocols.TCP)} TCP and ${formatCount(s.protocols.UDP)} UDP packets`,
  },
  {
    title: 'TCP handshake',
    idea: 'Before sending data, TCP says hello in three steps: SYN ("can we talk?"), SYN-ACK ("yes"), ACK ("great").',
    detail: 'The time from SYN to SYN-ACK is one round trip, so NetPulse measures latency without sending anything. RST means the port is closed.',
    see: 'TCP handshakes table', link: '#/traffic',
    live: (s) => `${formatCount(s.handshakes.counts.established)} completed, typical round trip ${formatMs(s.handshakes.median_rtt_ms)}`,
  },
  {
    title: 'DNS',
    idea: 'DNS is the phone book of the internet. It turns a name such as example.com into an IP address before any connection starts.',
    detail: 'It normally uses UDP port 53. If DNS fails, websites seem down even though the connection works.',
    see: 'DNS lookups table', link: '#/traffic',
    live: (s) => `${formatCount(s.protocols.DNS)} DNS packets in the last minute`,
  },
  {
    title: 'HTTP and HTTPS',
    idea: 'HTTP (port 80) is readable by anyone on the path. HTTPS (port 443) is the same conversation encrypted with TLS.',
    detail: 'With HTTPS a monitor still sees who talks to whom and how much, but not what is said. That is why NetPulse works with metadata.',
    see: 'Applications list', link: '#/traffic',
  },
  {
    title: 'ICMP, ping and traceroute',
    idea: 'Ping sends an ICMP echo request and times the answer. That gives latency, jitter and packet loss.',
    detail: 'Every packet has a TTL that drops by one at each router. Traceroute sends TTL 1, 2, 3… and each router where it reaches zero reveals itself.',
    see: 'Health checks and traceroute', link: '#/health',
  },
  {
    title: 'Throughput and congestion',
    idea: 'Bandwidth is how wide the pipe is. Throughput is how much actually flows. When too much arrives, queues fill up, latency rises and packets are dropped.',
    detail: 'NetPulse learns your usual rate and raises an alert when traffic stays far above it for three seconds.',
    see: 'Throughput chart', link: '#/overview',
    live: (s) => `Now: ${formatBits(s.rates.bits_in_per_s)} down, ${formatBits(s.rates.bits_out_per_s)} up`,
  },
  {
    title: 'Port scans and floods',
    idea: 'A port scan knocks on many doors to find an open one. A flood sends so many requests that real visitors cannot get through.',
    detail: 'A SYN flood starts handshakes and never finishes them. NetPulse compares SYN packets with follow-up packets to tell a flood from a busy server.',
    see: 'Run the demo, then open Alerts', link: '#/alerts',
  },
]

export function LearnPage() {
  const { snapshot } = useLive()
  const active = snapshot?.status.running ? snapshot : null
  return (
    <div className="space-y-4">
      <Intro>
        The networking ideas behind NetPulse, each linked to the place where you can watch it happen. The full guide with
        interview questions is in docs/GUIDE.md.
      </Intro>
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        {TOPICS.map((t) => (
          <article key={t.title} className="flex flex-col rounded-lg border border-line bg-surface p-4 text-sm">
            <h2 className="font-semibold">{t.title}</h2>
            <p className="mt-2">{t.idea}</p>
            <p className="mt-2 text-muted">{t.detail}</p>
            <div className="mt-auto pt-3">
              {active && t.live && <p className="mb-1 font-medium">{t.live(active)}</p>}
              <a href={t.link} className="link">See it: {t.see}</a>
            </div>
          </article>
        ))}
      </div>
    </div>
  )
}
