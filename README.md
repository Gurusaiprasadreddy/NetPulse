# NetPulse – Intelligent Network Traffic Monitoring & Anomaly Detection System

NetPulse captures live network traffic, explains what is happening on the network, and raises alerts for unusual
patterns such as port scans, floods and traffic spikes.

![Overview page](docs/images/overview.png)

New to networking? Start with [docs/GUIDE.md](docs/GUIDE.md). It explains every concept, gives a week-by-week learning
plan and prepares you for interview questions.

## Features

| Feature | What it does |
|---|---|
| Live packet capture | Captures from Wi-Fi, Ethernet or loopback with Scapy and Npcap, with optional filters |
| Protocol analysis | Recognises TCP, UDP, DNS, ICMP, ARP, HTTP, HTTPS, QUIC and more. Tracks TCP handshakes |
| Traffic analytics | Throughput, protocol mix, conversations and a live network map |
| Host monitoring | Every IP address seen: where it is, what it uses, who it talks to and which alerts it caused |
| Anomaly detection | Seven rules plus a machine learning model that learns your normal traffic |
| Network health | Latency, jitter, packet loss, uptime and traceroute |
| Alerts | Pop-ups in the dashboard and optional desktop notifications, each with a plain-language explanation |
| System status | Shows whether each module is working, ready, off or has a problem |
| History | Every session is stored in PostgreSQL. Imports Wireshark and tcpdump files, exports CSV |

**Privacy:** only packet headers are analysed. Packet contents are never stored or shown. DNS names appear in the live
view but are not saved.

## Start (Windows)

Install [Python 3.11+](https://www.python.org), [Node.js 20+](https://nodejs.org),
[Docker Desktop](https://www.docker.com/products/docker-desktop/) and [Npcap](https://npcap.com). Open Docker Desktop, then double-click
**`start.bat`**. The first start takes a few minutes because it installs packages.

The dashboard opens at <http://localhost:5173>. Press **Run demo** to watch simulated attacks being detected, or choose
your network and press **Start capture**.

> Only capture traffic on networks you own or have permission to monitor.

<details>
<summary>Start each part by hand</summary>

```powershell
Copy-Item .env.example .env        # then set POSTGRES_PASSWORD
docker compose up -d postgres

cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m uvicorn app.main:app --port 8000

# in a second terminal
cd frontend
npm ci
npm run dev
```
</details>

### Everything in Docker

```powershell
docker compose --profile app up -d --build       # http://localhost:8090
docker compose --profile grafana up -d           # http://localhost:3004 (user: admin)
```

On Windows and macOS, a container only sees its own traffic. Use Docker for the demo and for importing files, and
`start.bat` for live capture. The Grafana password is `GRAFANA_ADMIN_PASSWORD` from `.env`, or the database password if
that is not set.

## Test detection with real packets

Choose **Loopback (this computer only)**, press **Start capture**, wait 30 seconds, then run:

```powershell
.\backend\.venv\Scripts\python.exe backend\tools\traffic_lab.py all
```

It sends harmless traffic to your own computer. Expect a port scan, a DNS burst and a traffic spike alert.

## Architecture

```mermaid
flowchart LR
  NIC[Network interface] --> CAP[Capture engine<br/>Scapy + Npcap]
  PCAP[.pcap file] --> PARSE
  DEMO[Demo simulator] --> LIVE
  CAP --> PARSE[Protocol parser<br/>headers only]
  PARSE --> LIVE[Live analytics<br/>60-second window]
  PARSE --> DET[Detection<br/>rules + Isolation Forest]
  DEMO --> DET
  PROBE[Health probes<br/>ICMP, TCP, DNS] --> DB
  LIVE --> WS[FastAPI + WebSocket]
  DET --> WS
  DET --> DB[(PostgreSQL)]
  PARSE --> DB
  PROBE --> WS
  WS --> UI[React dashboard]
  DB --> UI
  DB --> GRAF[Grafana]
```

| Folder | Contents |
|---|---|
| `backend/app/capture` | Capture engine, interface discovery, filters, simulator, aggregation |
| `backend/app/protocols` | Packet parsers: a fast one for common traffic, Scapy for everything else |
| `backend/app/analytics` | Live window, TCP handshake tracker, 1-minute rollup |
| `backend/app/anomaly` | Detection rules and machine learning |
| `backend/app/health` | Ping, traceroute, TCP and DNS probes |
| `backend/app/services` | Session control, alerts, health loop, live broadcast |
| `backend/app/api` | REST and WebSocket endpoints. Interactive docs at <http://127.0.0.1:8000/docs> |
| `backend/tools` | Safe test-traffic generator |
| `frontend/src` | React dashboard (Chart.js and D3) |

## Tests

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest
```

Tests use a separate `netpulse_test` database and never touch your captures. They include real loopback capture, so they
need Npcap.

## Known limits

- One computer on a switched or Wi-Fi network sees its own traffic plus broadcasts, not everybody's traffic.
- On the development laptop it captured about 14,000 packets per second without loss. Beyond its limit, packets are
  skipped and the dashboard shows how many.
- Alerts are hints. Rules can be tuned in `.env`.
- The API has no login. It accepts connections from this computer only, so do not expose it to a network.
