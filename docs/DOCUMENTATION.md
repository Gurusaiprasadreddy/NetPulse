# NetPulse technical documentation

For anyone who installs, uses or changes NetPulse. The networking ideas behind it are explained in the
[beginner guide](GUIDE.md); goals, design decisions and results are in the [project report](NetPulse_Project_Report.pdf).

1. [Installation](#1-installation)
2. [Using the dashboard](#2-using-the-dashboard)
3. [Settings](#3-settings)
4. [Architecture](#4-architecture)
5. [Source code](#5-source-code)
6. [Database](#6-database)
7. [API](#7-api)
8. [Detection](#8-detection)
9. [Security](#9-security)
10. [Tests](#10-tests)
11. [Maintenance](#11-maintenance)
12. [Changing NetPulse](#12-changing-netpulse)

## 1. Installation

### Requirements

| Software | Version | Needed for |
|---|---|---|
| Python | 3.11 or newer | Backend |
| Node.js | 20 or newer (22 to run the dashboard tests) | Dashboard |
| Docker Desktop | Any recent version | PostgreSQL 16 |
| Npcap | Any recent version | Packet capture on Windows |

### Windows

1. Install the four programs and open Docker Desktop.
2. Double-click `start.bat`.

The script creates `.env` with a random database password if it is missing, installs packages, starts PostgreSQL, updates
the database tables, and opens the backend and the dashboard in two windows. Closing those two windows stops NetPulse.

| Address | What is there |
|---|---|
| <http://localhost:5173> | Dashboard |
| <http://127.0.0.1:8000/docs> | Interactive API documentation |

The commands for starting each part by hand are in the [README](../README.md#start-windows).

### Docker only

```powershell
Copy-Item .env.example .env                    # then set POSTGRES_PASSWORD
docker compose --profile app up -d --build     # dashboard at http://localhost:8090
docker compose --profile grafana up -d         # optional, http://localhost:3004, user "admin"
```

On Windows and macOS, a container sees only its own traffic. Use this way for the demo and for importing files, not for live
capture.

### Linux

Live capture needs `libpcap` and administrator rights, or the capabilities `NET_RAW` and `NET_ADMIN`. The automatic tests run
on Ubuntu; `start.bat` is for Windows only.

## 2. Using the dashboard

### Three ways to get data

| Way | How | Notes |
|---|---|---|
| Demo | **Run demo** | Simulated office traffic with six attacks. Nothing is sent on the network |
| Live capture | **Start capture**, choose an interface and a filter | Only on networks you own or may monitor |
| Capture file | **History**, import | `.pcap`, `.pcapng` or `.cap`, up to 100 MB. At most 200,000 packets are read |

Only one session runs at a time. Everything except the packet list and DNS names is saved.

### Pages

| Page | Use it to |
|---|---|
| Overview | See throughput, protocols, busiest hosts, health and latest alerts at a glance |
| Traffic | Watch packets arrive, follow TCP handshakes, see applications and DNS lookups |
| Hosts | Search an address; see its owner, applications and conversations |
| Network map | See who talks to whom: the 25 biggest conversations of the last 60 seconds |
| Network health | Check latency, jitter, loss and uptime; run a traceroute |
| Alerts | Read why something was reported; acknowledge it or mark it as a false alarm |
| Detection | See the rules and their limits; train the model |
| History | Open, export (CSV, PDF) or delete a session; import a file |
| System | Check every module; send a test message; set preferences |
| Learn | Read short explanations of the networking terms |

### Training the model

1. Capture normal traffic without a filter. At least 120 seconds are needed; longer and more varied is better.
2. Open **Detection** and train on your own traffic.
3. Capture again on the same interface. The model is not used on other interfaces or with a filter.

Mark wrong alerts as false alarms before training. Seconds close to other rule alerts are left out of the training data.

## 3. Settings

All settings are in `.env` in the project folder. Restart NetPulse after a change. Every setting has a default, except the
database user and password. `.env` is ignored by Git and must stay that way, because it contains passwords.

### General and capture

| Setting | Default | Meaning |
|---|---|---|
| `LOG_LEVEL` | `INFO` | Amount of log output |
| `SAMPLE_DATA_MODE` | `false` | Start the demo with the backend |
| `AUTHORIZED_INTERFACES` | empty | Comma-separated list of the only interfaces that may be captured; empty allows all |
| `CAPTURE_QUEUE_MAX_SIZE` | `50000` | Packets that may wait for processing. More are skipped and counted |
| `MAX_ENDPOINTS_PER_WINDOW` | `500` | Conversations saved per 10-second window |
| `PCAP_MAX_MB`, `PCAP_MAX_PACKETS` | `100`, `200000` | Limits for imported files |

### Detection rules

| Setting | Default | Meaning |
|---|---|---|
| `RULE_PORT_SCAN_PORTS` | `15` | Ports tried in 10 seconds; half as many count over 5 minutes |
| `RULE_HOST_SWEEP_HOSTS` | `20` | Machines contacted in 10 seconds; half as many pings count over 5 minutes |
| `RULE_SYN_FLOOD_SYNS` | `200` | Connection requests to one service in 10 seconds |
| `RULE_ICMP_FLOOD_ECHOES` | `200` | Pings to one host in 10 seconds |
| `RULE_DNS_BURST_QUERIES` | `100` | Lookups by one host in 10 seconds |
| `RULE_SPIKE_MIN_BYTES_PER_S` | `1000000` | A traffic spike must reach this (8 Mbps) |
| `ALERT_COOLDOWN_SECONDS` | `60` | An ongoing activity is not reported again within this time |

### Login and notifications

| Setting | Default | Meaning |
|---|---|---|
| `APP_PASSWORD` | empty | If set, the dashboard and API need a login |
| `LOGIN_HOURS` | `12` | How long a login lasts |
| `NOTIFY_MIN_SEVERITY` | `medium` | Lowest severity sent by email or Telegram: `low`, `medium`, `high` or `critical` |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `ALERT_EMAIL_TO` | empty, port `587` | Email. Gmail needs an "app password" |
| `SMTP_TLS`, `SMTP_FROM` | `true`, empty | Encryption, and a sender address if it differs from the user |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | empty | Telegram bot |

### Network health

| Setting | Default | Meaning |
|---|---|---|
| `HEALTH_MONITOR_ENABLED` | `true` | Turn the checks on or off |
| `HEALTH_INTERVAL_SECONDS` | `15` | Time between checks, at least 5 |
| `HEALTH_TARGETS` | router, 1.1.1.1, 8.8.8.8, example.com | Comma-separated: `gateway`, `icmp:<host>`, `tcp:<host>:<port>`, `dns:<name>` |

### Server and database

| Setting | Default | Meaning |
|---|---|---|
| `ALLOWED_HOSTS` | `localhost,127.0.0.1` | Host names the API answers to |
| `CORS_ORIGINS` | the dashboard on port 5173 | Websites that may use the API |
| `POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD` | see `.env.example` | Database connection |
| `DATABASE_URL` | empty | Replaces the `POSTGRES_...` values for the backend |
| `GRAFANA_ADMIN_PASSWORD` | database password | Password for Grafana |
| `DB_BATCH_SIZE` | `500` | Rows written to the database in one step |
| `APP_NAME`, `APP_ENV`, `APP_HOST`, `APP_PORT` | `NetPulse`, `development`, `127.0.0.1`, `8000` | Names only. The real address and port are set in `start.ps1` |

How long data is kept is listed under [Database](#6-database).

## 4. Architecture

```mermaid
flowchart TD
  NIC[Network card] --> SNIFF[Capture engine<br/>background thread]
  FILE[Capture file] --> PARSE
  SNIFF --> PARSE[Protocol parser<br/>headers only]
  PARSE --> LOOP[MonitorService<br/>once per second]
  DEMO[Demo simulator] --> LOOP
  LOOP --> LIVE[Live analytics<br/>handshake tracker]
  LOOP --> DET[Rules and model]
  LOOP -->|every 10 s| DB[(PostgreSQL)]
  DET --> ALERTS[Alert service]
  ALERTS --> DB
  ALERTS --> MSG[Email, Telegram]
  PROBE[Health monitor<br/>every 15 s] --> DB
  LIVE --> WS[WebSocket]
  ALERTS --> WS
  PROBE --> WS
  WS --> UI[React dashboard]
  DB --> REST[REST API] --> UI
```

The backend is one Python process. `MonitorService` owns the session and is the only place where live data is processed.

| Job | How often |
|---|---|
| Empty the packet queue, update analytics, run detection, send the snapshot | Every second |
| Save metrics and conversations | Every 10 seconds |
| Summarise seconds into minutes | Every minute |
| Check network health | Every 15 seconds |
| Delete expired data | Every hour |

Memory use is limited by fixed sizes: 50,000 waiting packets, 300 seconds of live history, 5,000 hosts and 5,000 open
handshakes.

An imported file goes through the same parser and rules in one pass. The model is not applied to it.

## 5. Source code

### Backend (`backend/app`)

| File or folder | Responsibility |
|---|---|
| `main.py` | Creates the application, starts and stops the background work |
| `core/config.py` | All settings with defaults and limits |
| `capture/interfaces.py` | Finds the network interfaces and whether they are connected |
| `capture/sniffer.py` | Captures packets in a thread and puts them into the queue |
| `capture/filters.py` | Filter presets and validation of custom filters |
| `capture/pipeline.py` | Turns packets into totals per second and per conversation |
| `capture/simulator.py`, `sample_data.py` | Demo traffic and its attacks |
| `protocols/fast_parser.py` | Reads common packets from fixed byte positions |
| `protocols/parser.py` | Reads all other packets with Scapy |
| `protocols/schemas.py` | The packet record both parsers produce |
| `analytics/live.py` | Live window, hosts, conversations, map |
| `analytics/handshakes.py` | Follows SYN, SYN-ACK and ACK, measures the round trip |
| `analytics/rollup.py` | One-minute summaries |
| `anomaly/rules.py` | The seven rules |
| `anomaly/ml.py` | Training, saving and use of the model |
| `health/icmp.py`, `probes.py` | Ping, traceroute, TCP and DNS checks |
| `services/monitor.py` | The monitoring loop and session control |
| `services/alerts.py`, `notify.py` | Saves alerts and sends them by email or Telegram |
| `services/health_monitor.py` | Runs the health checks and raises outage alerts |
| `services/broadcast.py` | Sends messages to all open dashboards |
| `services/ipinfo.py` | Finds country and owner of an address in the local list |
| `services/report.py` | PDF report |
| `db/` | Tables, connection, queries, deletion of old data |
| `api/` | Login, protection and the endpoints |

### Dashboard (`frontend/src`)

| Folder | Responsibility |
|---|---|
| `App.tsx` | Menu, page selection and page frame |
| `pages/` | One file per page |
| `components/` | Charts, alert cards, login screen, capture dialog, basic elements |
| `hooks/live.tsx` | WebSocket connection and the live state all pages share |
| `hooks/capture.tsx` | Start, stop and demo actions |
| `services/api.ts` | Calls to the REST API |
| `types/api.ts` | Types of all API answers |

### Tools (`backend/tools`)

| Script | Purpose |
|---|---|
| `traffic_lab.py` | Sends harmless test traffic to this computer: port scan, DNS burst, traffic spike |
| `download_ip_data.py` | Downloads the list of address owners |
| `evaluate_dataset.py` | Repeats the measurement on the DARPA dataset (960 MB download) |

## 6. Database

```mermaid
erDiagram
  capture_sessions ||--o{ traffic_metrics_1s : has
  capture_sessions ||--o{ traffic_metrics_1m : has
  capture_sessions ||--o{ endpoint_stats : has
  capture_sessions |o--o{ anomaly_alerts : raised
  health_checks
  ml_models
```

| Table | One row is | Important columns | Kept for | Setting |
|---|---|---|---|---|
| `capture_sessions` | A capture, demo or import | `mode` (`live`, `sample`, `pcap_replay`), `interface_name`, `status`, `started_at`, `total_packets` | Until deleted | |
| `traffic_metrics_1s` | One second of a session | `packet_count`, `byte_count`, counts per protocol, `syn_count`, `unique_src_ips` | 7 days | `RETENTION_METRICS_1S_DAYS` |
| `traffic_metrics_1m` | One minute of a session | As above, plus average and peak | 30 days | `RETENTION_METRICS_1M_DAYS` |
| `endpoint_stats` | One conversation in a 10-second window | `src_ip`, `dst_ip`, ports, `protocol`, `packet_count`, `byte_count` | 14 days | `RETENTION_ENDPOINT_STATS_DAYS` |
| `anomaly_alerts` | One alert | `rule_or_model_name`, `category`, `severity`, `source_ip`, `summary`, `explanation`, `status` | 90 days | `RETENTION_ALERTS_DAYS` |
| `health_checks` | One check of one target | `probe_type`, `rtt_avg_ms`, `jitter_ms`, `packet_loss_pct`, `status` | 30 days | `RETENTION_HEALTH_CHECKS_DAYS` |
| `ml_models` | One trained model | `version`, `sample_count`, `feature_names`, `is_active` | Until deleted | |

- `is_sample` marks demo data, so it can be hidden and never mixes with real data.
- Deleting a session through the dashboard or API also deletes its metrics, conversations and alerts.
- Times are stored in UTC and shown in local time.
- Data from an imported file is kept by its import date, not by the age of its packets.

Tables are changed with Alembic. The migrations are in `backend/alembic/versions`, and `start.bat` applies them.

## 7. API

All paths start with `/api/v1`. The interactive version at <http://127.0.0.1:8000/docs> shows every field and lets you try
each call. If `APP_PASSWORD` is set, sign in first; the login is kept in a cookie.

| Method and path | Purpose | Input |
|---|---|---|
| `GET /auth/status` | Is a login needed, and am I signed in? | |
| `POST /auth/login` | Sign in | `password` |
| `POST /auth/logout` | Sign out | |
| `GET /health` | Is the backend running? | |
| `GET /system/modules` | State of every module | |
| `POST /system/notifications/test` | Send a test message | |
| `GET /capture/interfaces` | Interfaces and filter presets | |
| `GET /capture/status` | Current session | |
| `POST /capture/start` | Start live capture | `interface`, optional `bpf_filter` |
| `POST /capture/demo` | Start the demo | |
| `POST /capture/stop` | Stop the session | |
| `POST /capture/pcap` | Import a capture file | `file` (upload) |
| `GET /analytics/live` | Live state, same as the WebSocket snapshot | |
| `GET /analytics/hosts` | All hosts of the session | |
| `GET /analytics/hosts/{ip}` | One host in detail | |
| `GET /sessions` | Saved sessions | `limit` |
| `GET /sessions/{id}` | One session with charts and top hosts | |
| `DELETE /sessions/{id}` | Delete a session that is not running | |
| `GET /sessions/{id}/export.csv` | Metrics as CSV | |
| `GET /sessions/{id}/report.pdf` | PDF report | |
| `GET /alerts` | Alerts, newest first | `status`, `severity`, `source_ip`, `include_sample`, `limit` (up to 500) |
| `PATCH /alerts/{id}` | Change the state of an alert | `status`: `open`, `acknowledged` or `false_positive` |
| `POST /alerts/acknowledge-all` | Acknowledge all open alerts | |
| `GET /detection/rules` | Rules and their limits | |
| `GET /ml/status` | Active model and training data | |
| `POST /ml/train` | Train a model | `source` (`live` or `sample`), `hours` (72), `contamination` (0.01) |
| `GET /network/health` | Latest health checks | |
| `GET /network/uptime` | Share of answered checks | `hours` (24) |
| `POST /network/traceroute` | Route to a host | `host` |

Example:

```powershell
Invoke-RestMethod -Method Post http://127.0.0.1:8000/api/v1/capture/demo
(Invoke-RestMethod "http://127.0.0.1:8000/api/v1/alerts?status=open&limit=5").alerts | Format-Table severity, summary
```

### Errors

An error has a matching status code and a readable text in `detail`.

| Code | Meaning |
|---|---|
| 400 | The input does not work, for example an unknown interface |
| 401 | Login needed or wrong password |
| 403 | Request from an unknown website, or missing administrator rights |
| 404 | Not found |
| 409 | Not possible now, for example a session is already running |
| 413 | File too large |
| 422 | A field is missing or has the wrong type |
| 429 | Too many wrong passwords; try again within a minute |
| 503 | Packet capture is not available, usually because Npcap is missing |

### WebSocket

Connect to `/api/v1/ws/live`. Every message is `{"type": ..., "data": ...}`.

| Type | Sent | Content |
|---|---|---|
| `snapshot` | On connecting, then every second during a session | Throughput, protocols, hosts, packets, map |
| `alert` | When an alert is raised | The alert |
| `health` | On connecting and after each check | State of all targets |
| `status` | When a session starts or stops | The session |
| `error` | When a problem occurs | Message text |

## 8. Detection

### Rules

| Rule | Name in the code | Raises an alert when |
|---|---|---|
| Port scan | `port_scan` | One host tries 15 ports of a target in 10 seconds, or 8 in 5 minutes, and is refused or gets no answer; or 3 ports with packets lacking the ACK flag in 5 minutes |
| Host sweep | `host_sweep` | One host contacts 20 machines the same way in 10 seconds, or pings 10 in 5 minutes. The limit is 5 times higher for ARP and Windows Update sharing (port 7680), and 4 times higher if most targets are public |
| SYN flood | `syn_flood` | A service gets 200 requests in 10 seconds, at least twice as many as other packets |
| ICMP flood | `icmp_flood` | A host gets 200 pings, or 50 replies it did not ask for, in 10 seconds |
| DNS burst | `dns_burst` | One host sends 100 lookups in 10 seconds |
| Traffic spike | `traffic_spike` | For 3 seconds in a row, traffic is 4 standard deviations above normal, 3 times normal, and at least 8 Mbps |
| ARP spoofing | `arp_spoof` | The hardware address behind an IP address changes |

### Model

| Property | Value |
|---|---|
| Input, per second | Packets, bytes, average packet size, shares of UDP, DNS, ICMP and SYN, number of source and destination addresses |
| Method | Isolation Forest with 100 trees, plus a distance check for values far outside the training data |
| Training data | At least 120 seconds without a filter from one interface; 1% are assumed to be unusual |
| Alert | When 3 of the last 5 seconds are unusual |
| Stored in | `backend/data/models` |

What it can and cannot find was measured on real attacks; see the [README](../README.md#how-well-does-it-detect-real-attacks).

## 9. Security

| Protection | Where |
|---|---|
| Connections from this computer only (`127.0.0.1`) | `start.ps1`, `docker-compose.yml` |
| Packet contents dropped while parsing | `protocols/` |
| Requests from unknown websites refused, also for WebSockets | `api/security.py` |
| Unknown host names refused, against DNS rebinding | `ALLOWED_HOSTS` |
| Optional password; signed cookie that scripts cannot read; a wait after 5 wrong passwords | `api/auth.py` |
| Uploaded capture files deleted right after reading | `api/v1/capture.py` |
| Address owners looked up in a local list | `services/ipinfo.py` |

**Before opening NetPulse to other computers:** set a long `APP_PASSWORD`, put it behind a web server with HTTPS, and add its
name to `ALLOWED_HOSTS` and `CORS_ORIGINS`. Without HTTPS, the password travels unencrypted.

## 10. Tests

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest      # 97 tests; needs the database and Npcap

cd ..\frontend
npm test                                  # 17 tests; needs Node.js 22
npm run build                             # also checks all types
```

Backend tests use a separate database, `netpulse_test`. They never touch saved captures.

After every push, GitHub Actions runs three jobs:

| Job | What it does |
|---|---|
| `backend` | All backend tests on Linux with PostgreSQL and real loopback capture |
| `dashboard` | Dashboard tests and build |
| `docker` | Builds and starts all containers, runs the demo and waits for the port scan alert |

To test detection by hand, capture on **Loopback**, wait 30 seconds and run
`.\backend\.venv\Scripts\python.exe backend\tools\traffic_lab.py all` from the project folder.

## 11. Maintenance

| Task | How |
|---|---|
| Back up the database | `docker exec netpulse-postgres pg_dump -U netpulse_user -d netpulse -Fc -f /tmp/netpulse.dump`, then `docker cp netpulse-postgres:/tmp/netpulse.dump .` |
| Update NetPulse | `git pull`, then `start.bat`. New packages and table changes are applied automatically |
| Update the address owner list | Run `backend/tools/download_ip_data.py` |
| Stop the database | `docker compose stop postgres` |
| Delete all data | `docker compose down -v`. This cannot be undone |

Changing `POSTGRES_PASSWORD` in `.env` does not change the password of an existing database. Change it in PostgreSQL as well.

Problems and their fixes are listed in the [guide](GUIDE.md#8-problems-and-fixes).

## 12. Changing NetPulse

**Add a detection rule**

1. Add its limit to `core/config.py` and `.env.example`.
2. Write the check in `RuleEngine` in `anomaly/rules.py`, with a summary and an explanation a beginner understands.
3. Add it to `describe_rules` in the same file, so the Detection page shows it.
4. Test in `tests/test_detection.py` that it finds the attack and stays quiet on normal traffic.

**Add an API endpoint**

1. Add it to the matching file in `api/v1`. A new file must also be registered in `api/v1/router.py`.
2. Add its answer to `frontend/src/types/api.ts` and the call to `services/api.ts`.
3. Test it in `tests/test_api.py`.

**Change a table**

1. Edit `db/models.py`.
2. In `backend`, run `.\.venv\Scripts\python.exe -m alembic revision --autogenerate -m "what changed"`.
3. Read the created file, then run `.\.venv\Scripts\python.exe -m alembic upgrade head`.
