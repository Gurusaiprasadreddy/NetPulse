export type Severity = 'low' | 'medium' | 'high' | 'critical'
export type AlertStatus = 'open' | 'acknowledged' | 'false_positive'
export type Protocol = 'TCP' | 'UDP' | 'DNS' | 'ICMP' | 'OTHER'

export interface CaptureStatus {
  running: boolean
  mode: 'live' | 'sample' | null
  session_id: string | null
  interface: string | null
  bpf_filter: string | null
  started_at: string | null
  dropped_packets: number
  storage_error: string | null
  ml: { active: boolean; model: string | null; last_score: number | null; trained_on: string | null }
}

export type TimelinePoint = { t: number; packets: number; bytes_in: number; bytes_out: number } & Record<Protocol, number>

export interface Talker {
  ip: string
  is_local: boolean
  is_private: boolean
  packets: number
  sent: number
  received: number
}

export interface Conversation {
  a: string
  b: string
  packets: number
  bytes: number
}

export interface PacketRow {
  time: string
  src: string | null
  src_port: number | null
  dst: string | null
  dst_port: number | null
  protocol: string
  app: string | null
  size: number
  flags: string | null
}

export type HandshakeOutcome = 'established' | 'refused' | 'aborted' | 'no_reply' | 'half_open'

export interface Snapshot {
  time: string
  status: CaptureStatus
  window_seconds: number
  rates: { packets_per_s: number; bits_in_per_s: number; bits_out_per_s: number }
  totals: { packets: number; bytes: number }
  timeline: TimelinePoint[]
  protocols: Record<Protocol, number>
  app_protocols: { name: string; packets: number }[]
  active_hosts: number
  top_talkers: Talker[]
  conversations: Conversation[]
  handshakes: {
    counts: Record<HandshakeOutcome, number>
    pending: number
    median_rtt_ms: number | null
    recent: {
      time: string
      client: string
      server: string
      outcome: HandshakeOutcome
      syn_to_synack_ms: number | null
      total_ms: number | null
      syn_retries: number
    }[]
  }
  recent_packets: PacketRow[]
  recent_dns: { time: string; name: string; is_response: boolean; client: string | null }[]
}

export interface HealthTarget {
  target_name: string
  target_host: string
  probe_type: 'icmp' | 'tcp' | 'dns'
  status: 'up' | 'degraded' | 'down'
  packet_loss_pct: number
  rtt_min_ms: number | null
  rtt_avg_ms: number | null
  rtt_max_ms: number | null
  jitter_ms: number | null
  checked_at: string
}

export interface NetworkHealth {
  enabled: boolean
  interval_seconds: number
  targets: HealthTarget[]
  history: Record<string, { t: string; rtt: number | null; loss: number; status: string }[]>
}

export interface Alert {
  id: string
  session_id: string | null
  detected_at: string
  is_sample: boolean
  detector_type: 'rule' | 'ml' | 'health'
  rule: string
  category: string
  severity: Severity
  score: number | null
  source_ip: string | null
  summary: string
  explanation: string
  metrics: Record<string, unknown>
  status: AlertStatus
}

export interface Session {
  id: string
  mode: 'live' | 'sample' | 'pcap_replay'
  is_sample: boolean
  name: string | null
  bpf_filter: string | null
  status: string
  started_at: string
  ended_at: string | null
  total_packets: number
  total_bytes: number
  error_message: string | null
  alert_count: number
}

export interface SessionDetail {
  session: Session
  step_seconds: number
  timeline: { t: number; packets_per_s: number; bits_per_s: number }[]
  totals: Record<string, number>
  protocols: Record<Protocol, number>
  top_hosts: { ip: string; sent: number; received: number }[]
  top_services: { protocol: string; port: number; bytes: number; packets: number }[]
  alerts: Alert[]
}

export interface Uptime {
  target_name: string
  checks: number
  uptime_pct: number
  avg_rtt_ms: number | null
  avg_loss_pct: number
}

export interface Traceroute {
  host: string
  address: string
  reached: boolean
  hops: { hop: number; ip: string | null; rtt_ms: number | null; status: string }[]
}

export interface MLStatus {
  models: {
    version: string
    source: 'live' | 'sample'
    trained_at: string
    sample_count: number
    contamination: number
    is_active: boolean
  }[]
  available_seconds: { live: number; sample: number }
  excluded_seconds: { live: number; sample: number }
  /** The interface a live model learns from */
  live_interface: string | null
  minimum_seconds: number
  features: string[]
}

export interface InterfaceList {
  interfaces: { name: string; description: string; ips: string[]; is_loopback: boolean; is_up: boolean }[]
  filter_presets: Record<string, string>
}

export type HostScope = 'this_computer' | 'local_network' | 'internet' | 'group'

export interface Host {
  ip: string
  scope: HostScope
  country: string | null
  owner: string | null
  packets: number
  sent: number
  received: number
  first_seen: string
  last_seen: string
  apps: string[]
}

export interface HostDetail extends Host {
  app_packets: { name: string; packets: number }[]
  peer_window_seconds: number
  peers: { ip: string; packets: number; bytes: number }[]
}

export type ModuleState = 'ok' | 'idle' | 'off' | 'error'

export interface ModuleStatus {
  name: string
  state: ModuleState
  detail: string
}

export interface DetectionRule {
  rule: string
  name: string
  severity: Severity
  limit: string
  description: string
  setting: string | null
  fired_7d: number
}

export interface SystemHealth {
  status: string
  version: string
  platform: { os: string; release: string; python_version: string }
  retention_policy: Record<string, number>
}
