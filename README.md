# NetPulse – Intelligent Network Traffic Monitoring & Anomaly Detection System

[![Tests](https://github.com/Gurusaiprasadreddy/NetPulse/actions/workflows/tests.yml/badge.svg)](https://github.com/Gurusaiprasadreddy/NetPulse/actions/workflows/tests.yml)

NetPulse captures live network traffic, explains what is happening on the network, and raises alerts for unusual
patterns such as port scans, floods and traffic spikes.

**Contents:** [Demo](#demo) · [Documents](#documents) · [Features](#features) · [Technology](#technology) ·
[Start](#start-windows) · [Results](#how-well-does-it-detect-real-attacks) · [Settings](#optional-settings) ·
[Architecture](#architecture) · [Tests](#tests) · [Limits](#known-limits) · [Author](#author)

## Demo

[![Animated preview of the NetPulse demo video](docs/images/demo.gif)](docs/demo.mp4)

**[▶ Watch the full video](docs/demo.mp4)** (2 minutes, with narration and captions)

## Documents

New to networking? Start with [docs/GUIDE.md](docs/GUIDE.md). It explains every concept, gives a week-by-week learning
plan and prepares you for interview questions.

| Document | For |
|---|---|
| [Beginner guide](docs/GUIDE.md) | Learning the networking ideas and presenting the project |
| [Project report](docs/NetPulse_Project_Report.pdf) ([Word](docs/NetPulse_Project_Report.docx)) | Problem, design, implementation, tests and results |
| [Technical documentation](docs/DOCUMENTATION.md) | Installing, configuring and changing NetPulse; database and API reference |

## Features

![Overview page](docs/images/overview.png)

| Feature | What it does |
|---|---|
| Live packet capture | Captures from Wi-Fi, Ethernet or loopback with Scapy and Npcap, with optional filters |
| Protocol analysis | Recognises TCP, UDP, DNS, ICMP, ARP, HTTP, HTTPS, QUIC and more. Tracks TCP handshakes |
| Traffic analytics | Throughput, protocol mix, conversations and a live network map |
| Host monitoring | Every IP address seen: its country and owner, what it uses, who it talks to and which alerts it caused |
| Anomaly detection | Seven rules plus a machine learning model that learns your normal traffic |
| Network health | Latency, jitter, packet loss, uptime and traceroute |
| Alerts | Pop-ups in the dashboard, optional desktop notifications, email and Telegram. Each has a plain-language explanation |
| System status | Shows whether each module is working, ready, off or has a problem |
| History | Every session is stored in PostgreSQL. Imports Wireshark and tcpdump files, exports CSV and a PDF report |
| Login | Optional password for the dashboard and the API |

**Privacy:** only packet headers are analysed. Packet contents are never stored or shown. DNS names appear in the live
view but are not saved. Countries and owners are looked up in a downloaded list, so no address is sent to a website.

## Technology

| Part | Built with |
|---|---|
| Packet capture | Scapy with Npcap (Windows) or libpcap (Linux) |
| Backend | Python, FastAPI, WebSocket, SQLAlchemy, Alembic |
| Machine learning | scikit-learn (Isolation Forest) |
| Database | PostgreSQL 16 |
| Dashboard | React, TypeScript, Tailwind CSS, Chart.js, D3 |
| Running and testing | Docker Compose, pytest, Vitest, GitHub Actions |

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

## How well does it detect real attacks?

Measured with the labelled [1999 DARPA evaluation data](https://www.ll.mit.edu/r-d/datasets/1999-darpa-intrusion-detection-evaluation-dataset),
using the default limits. The first test exposed two mistakes: FTP downloads were reported as port scans, and slow scans were
missed. The rules were improved with four days of traffic and then checked on two days that had not been looked at.

| Two unseen days (44 hours, 38 visible attacks) | Before | After |
|---|---|---|
| Attacks found by the rules | 2 | 6 |
| Port scans found | 0 of 2 | 2 of 2 |
| SYN floods (neptune) found | 1 of 2 | 2 of 2 |
| False alarms | 39 | 0 |

The SYN floods were reported as port scans, because this attack hits many ports at once. Two of the other hits may be
coincidence: they were also reported as port scans, which is not how those attacks work.

The rules find scans and floods, not break-ins. Most of the other attacks (password guessing, program exploits) are hidden in
packet contents, which NetPulse does not read. On the four tuning days, the rules found 7 of 68 attacks with 5 false alarms.

The machine learning model is only a weak hint here: 46 of its 82 alerts on the unseen days fell into an attack, and 31 would
have by chance. The data is old, so results on a modern network will differ. Repeat the test with
`python backend/tools/evaluate_dataset.py --help`.

## Optional settings

Edit `.env`, then restart NetPulse. **System** in the dashboard shows whether each one works.

| To get | Set |
|---|---|
| A login page | `APP_PASSWORD` |
| Alerts by email | `SMTP_HOST`, `SMTP_USER`, `SMTP_PASSWORD`, `ALERT_EMAIL_TO`. Gmail needs an "app password" |
| Alerts on Telegram | `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` |
| More or fewer alerts | The `RULE_...` limits |

The [technical documentation](docs/DOCUMENTATION.md#3-settings) explains every setting. Press **Send test message** in **System** to check email and Telegram.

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
| `backend/app/api` | REST and WebSocket endpoints, listed in the [API reference](docs/DOCUMENTATION.md#7-api). Interactive docs at <http://127.0.0.1:8000/docs> |
| `backend/tools` | Safe test-traffic generator, IP owner list download, evaluation on real attacks |
| `frontend/src` | React dashboard (Chart.js and D3) |

## Tests

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest

cd ..\frontend
npm test            # needs Node.js 22+
```

There are 97 backend tests and 17 dashboard tests. Backend tests use a separate `netpulse_test` database and never touch your captures. They include real loopback capture, so they
need Npcap. GitHub runs all tests on Linux after every push, builds the Docker images and checks that the demo attack is
detected in them.

## Known limits

- One computer on a switched or Wi-Fi network sees its own traffic plus broadcasts, not everybody's traffic.
- On the development laptop it captured about 14,000 packets per second without loss. Beyond its limit, packets are
  skipped and the dashboard shows how many.
- Alerts are hints. Rules can be tuned in `.env`.
- NetPulse accepts connections from this computer only. Before you open it to others, set `APP_PASSWORD` and put it behind
  HTTPS, because the password would otherwise travel unencrypted.

## Author

**B. Guru Sai Prasad Reddy**, B.Tech Computer Science and Engineering, Amrita Vishwa Vidyapeetham

## Licence

[MIT](LICENSE). IP owner data comes from [iptoasn.com](https://iptoasn.com) (public domain).
