# NetPulse guide for beginners

This guide assumes you know nothing about networking. Work through it in order.

1. [What NetPulse does](#1-what-netpulse-does)
2. [Your first 15 minutes](#2-your-first-15-minutes)
3. [The networking you need](#3-the-networking-you-need)
4. [How the code works](#4-how-the-code-works)
5. [Six-week learning plan](#5-six-week-learning-plan)
6. [Interview questions](#6-interview-questions)
7. [Showing the project](#7-showing-the-project)
8. [Problems and fixes](#8-problems-and-fixes)

## 1. What NetPulse does

Imagine standing next to a post office conveyor belt. You may not open the letters, but you can read each envelope: who
sent it, who receives it, how big it is. After a while you know what a normal day looks like, and you notice when someone
suddenly posts letters to every house in the street.

NetPulse does that with network traffic:

1. **Capture**: copy each packet that passes your network card.
2. **Parse**: read the "envelope" (headers) and throw the contents away.
3. **Analyse**: count packets, bytes, protocols and hosts for every second.
4. **Detect**: compare with rules and with learned normal behaviour.
5. **Store and show**: save the numbers and update the dashboard every second.

## 2. Your first 15 minutes

1. Double-click `start.bat` (see the README). The dashboard opens.
2. Press **Run demo**. This traffic is simulated, so nothing is sent on your network. The attacks follow a fixed schedule:

   | Time | Attack | Alert |
   |---|---|---|
   | 0:45 | One host tries many ports on a server | Port scan |
   | 1:20 | One host sends far too many DNS questions | DNS burst |
   | 1:55 | Thousands of half-finished connections | SYN flood |
   | 2:30 | Far too many pings | ICMP flood |
   | 3:05 | Sudden huge download | Traffic spike |
   | 3:40 | Someone impersonates the router | ARP spoofing |

3. Open **Alerts** and read the explanations.
4. Press **Stop**. Choose your Wi-Fi and press **Start capture**. Open a website and watch the **Traffic** page.
5. Open **Learn** in the dashboard. Each idea links to the place where you can see it.

## 3. The networking you need

**Packet.** Data is cut into pieces of up to about 1,500 bytes. Each has headers (the envelope) and a payload (the letter).

**Layers.** Each layer wraps the one above it:

| Layer | Job | Example | In NetPulse |
|---|---|---|---|
| 7 Application | What the data means | HTTP, DNS | "Application" column |
| 4 Transport | Which program, reliable or not | TCP, UDP | Ports, flags, handshakes |
| 3 Network | Which computer, across networks | IP, ICMP | IP addresses, ping, traceroute |
| 2 Data link | Which device on the local network | Ethernet, ARP | ARP spoofing rule |
| 1 Physical | Signals | Cable, radio | Handled by hardware |

Layers 5 and 6 (session, presentation) exist in the OSI model but have no separate header in everyday TCP/IP.

**IP address and port.** The address finds the computer, the port finds the program. `93.184.215.14:443` means "the secure
web server on that computer". Your side uses a random high port so that answers find the right browser tab.

**TCP.** Reliable. Starts with the three-way handshake: SYN, SYN-ACK, ACK. Lost data is sent again. Ends with FIN, or RST
when refused.

**UDP.** No handshake and no guarantee. Faster to start. Used for DNS, calls, games and QUIC.

**DNS.** Translates names to addresses, usually over UDP port 53.

**ICMP.** Control messages. Ping sends "echo request" (type 8) and waits for "echo reply" (type 0).

**TTL and traceroute.** Every router lowers the TTL (time to live) by one. At zero, the router discards the packet and
tells the sender. Traceroute sends TTL 1, 2, 3 and so on to make each router reveal itself.

**ARP.** Finds the hardware (MAC) address for a local IP address. Nobody checks the answer, which makes spoofing possible.

**Four numbers for network quality:**

| Term | Meaning | Good value at home |
|---|---|---|
| Latency | Time for a round trip | Under 50 ms |
| Jitter | How much latency varies | Under 10 ms |
| Packet loss | Share of packets that never arrive | 0% |
| Throughput | Data actually moved per second | Close to what you pay for |

## 4. How the code works

Follow one packet. You are visiting a website, and your computer sends a SYN to port 443.

1. **`capture/sniffer.py`**: Npcap copies the packet from the network card. NetPulse's `_on_packet` runs in a background thread.
2. **`protocols/fast_parser.py`**: reads IP, TCP and the port straight from the bytes, and returns a small `PacketMetadata`
   record. The payload is dropped here. Unusual packets go to `parser.py`, which uses Scapy. The record goes into a queue with a size limit, so a traffic burst cannot use up all memory.
3. **`services/monitor.py`**: once per second, takes everything from the queue. This is the heart of the program.
4. **`analytics/live.py`**: adds the packet to the current second. `analytics/handshakes.py` remembers the SYN and waits for
   the SYN-ACK.
5. **`anomaly/rules.py`**: when the second is complete, updates a sliding 10-second window (5 minutes for slow scans) and checks
   seven rules.
6. **`anomaly/ml.py`**: if a model is trained, turns the second into nine numbers and scores them.
7. **`capture/pipeline.py`**: every 10 seconds, writes totals to PostgreSQL. Individual packets are not stored.
8. **`services/broadcast.py`**: sends the new snapshot to every open dashboard over a WebSocket.
9. **`frontend/src/hooks/live.tsx`**: receives it and React redraws the charts.

### The detection rules

| Rule | Fires when, within 10 seconds | Why it works |
|---|---|---|
| Port scan | One host tries 15 or more ports of one target and is not let in | Normal programs use one or two |
| Host sweep | One host contacts 20 or more machines the same way | Looking for devices |
| SYN flood | 200 or more SYNs to one service with few follow-up packets | Handshakes never finish |
| ICMP flood | 200 or more pings to one host, or 50 ping replies it never asked for | Normal is about 10 and 0 |
| DNS burst | 100 or more DNS questions from one host | Malware or data smuggling |
| Traffic spike | Far above the learned average for 3 seconds in a row | Congestion or data theft |
| ARP spoofing | An IP address suddenly has a different MAC address | Impersonation |

Careful attackers go slowly, so scans are also counted over 5 minutes: 8 closed ports or 10 pinged hosts are then enough.
Three ports are enough if the packets lack the ACK flag that every normal packet after the first one carries.

### The machine learning model

An Isolation Forest builds many random decision trees. Unusual points are separated from the rest after only a few splits,
normal points need many. It needs no labelled attacks, only examples of normal traffic, and it says *unusual*, not *malicious*.

The forest has one weakness: it cannot rate a value beyond its training range as worse than the edge of that range. Alone, it
missed most simulated attacks. NetPulse therefore also measures how far each number is from its usual value, and flags seconds
that lie far outside anything in the training data. With both, simulated tests found 24 of 25 port scans and all 100 other
attacks. About 1 normal second in 80 still looks unusual, so an alert needs 3 unusual seconds out of 5. These numbers come from
simulated traffic. Expect more false alarms on a real network until you have trained on varied activity.

To train it, capture at least a few minutes of normal use (longer is better), open **Detection** and press **Train model**.
Seconds close to an alert are left out, so attacks do not become "normal". The model learns from the interface you captured most
and is used only there, without a filter: a model of your Wi-Fi would find everything on Loopback unusual.

### Design decisions worth explaining

- **Rules first, then ML.** Rules are predictable and explainable. ML adds what nobody wrote a rule for.
- **Only metadata.** Better privacy, far less storage, and enough to detect these attacks.
- **Seconds, then minutes.** Per-second data is kept 7 days, per-minute data 30 days. This keeps the database small.
- **WebSocket instead of polling.** The server pushes changes, so there is less traffic and less delay.
- **No Redis.** One process serves the live data from memory. Redis would make sense with several backend servers.
- **Origin and host checks.** Without them, any website open in your browser could control this local API.

## 5. Six-week learning plan

The code is finished, so your job is to understand it well enough to rebuild any part. Do not skip the exercises.

| Week | Learn | Do |
|---|---|---|
| 1 | Section 3. IP, ports, TCP, UDP, DNS | Install Wireshark. Capture a page load, find the DNS question and the three handshake packets |
| 2 | `sniffer.py`, `parser.py`, then `fast_parser.py` and their tests | Save a Wireshark file, import it on the History page, compare the counts. Then make the parser recognise one more port |
| 3 | `live.py`, `handshakes.py`, `icmp.py` | Compare NetPulse's latency with `ping` and its hops with `tracert` |
| 4 | `rules.py`, `ml.py` | Change `RULE_PORT_SCAN_PORTS` in `.env` and rerun the traffic lab. Then write an eighth rule with a test, for example many RSTs from one host |
| 5 | `monitor.py`, `api/`, `frontend/src/hooks/live.tsx` | Try the endpoints at `http://127.0.0.1:8000/docs`. Add one number to the Overview page |
| 6 | Docker files, README | Run everything in Docker. Record a three-minute demo. Practise section 6 aloud |

## 6. Interview questions

**Explain your project in one minute.**
NetPulse captures packets with Scapy, extracts header metadata, and aggregates it per second. Seven rules and an Isolation
Forest look for anomalies. Results go to PostgreSQL and are pushed to a React dashboard over WebSockets. It also measures
latency, jitter and loss with its own ICMP implementation.

**What happens when you type a URL in the browser?**
DNS lookup, TCP handshake (or QUIC), TLS handshake, HTTP request, response, rendering. In NetPulse you can watch the DNS
question, then the SYN to port 443, then the data.

**Why does TCP need three steps, not two?**
Both sides must confirm the other's starting sequence number. After two steps the server would not know whether the client
received its number.

**How do you tell a SYN flood from a busy server?**
By the ratio. A real client follows its SYN with an ACK and data. The rule needs at least 200 SYNs *and* at least twice as many
SYNs as other packets. There is a test with 300 healthy connections that must not raise an alert.

**How do you measure latency without sending anything?**
The time between SYN and SYN-ACK is one round trip. The tracker matches them by checking that the acknowledgement number is
the sequence number plus one.

**How does your traceroute work?**
It sends pings with TTL 1, 2, 3 and so on, and records who answers "TTL expired". On Windows it calls `IcmpSendEcho`. On
Linux it builds the ICMP packet, including the checksum, on a raw socket.

**What if packets arrive faster than you can process them?**
The queue has a fixed size. When it is full, packets are dropped and counted, and the dashboard shows the number. That is
better than running out of memory. Packets lost earlier, inside the capture driver, are counted too.

**How did you improve performance?**
I measured first. Scapy decoded about 2,500 packets per second, because it builds an object for every layer. Analysis was 40
times faster, so decoding was the bottleneck. I wrote a parser that reads header fields from fixed byte positions and keeps
Scapy as a fallback. It decodes about 60,000 per second, and tests compare both parsers on 26 kinds of packets. In a loopback
test at 14,000 packets per second nothing was lost. To go further I would use C, eBPF or a tool like Zeek.

**Can you see what people do on HTTPS sites?**
No. Contents are encrypted. Addresses, sizes and timing stay visible, and often the domain name through DNS.

**How do you handle false alarms?**
On a real campus network, routers sent ARP requests for 20 to 30 hosts every 10 seconds, and Windows Update contacted many
computers on port 7680. Both triggered the sweep rule, so those two now need five times as many hosts. There are tests for it.
Alerts can also be marked as false alarms, and each repeated alert is silenced while the activity continues.

**How good is the detection?**
All six simulated attacks were found with three random seeds, and 30 simulated minutes of normal traffic raised no rule
alerts. I then tested on the 1999 DARPA dataset, which contains real packets and labelled attacks. The first result was poor: the
port scan rule reported FTP servers, because they open a new connection to a new port for every file. Those connections were
all accepted, while a scanner is mostly refused. So the rule now counts only ports that refused or did not answer, and scans are
also counted over five minutes. On two days I had not looked at before, false alarms fell from 39 to 0 and the rules found 6
attacks instead of 2, including both port scans and both SYN floods (reported as port scans, because they hit many ports).

Be honest about the limits: 32 of the 38 visible attacks were not found by the rules. Most are break-ins that show only in packet
contents. The model was little better than chance, and the data is from 1999. A next step would be a modern dataset such as
CICIDS2017.

**Why test on days you had not looked at?**
If I tune a rule on some data and then test on the same data, it looks better than it is. Unseen data shows whether the
improvement is real.

**Tell me about a hard bug.**
Two real ones from this project:
- *Deadlock.* `stop()` held a lock and then read a property that needed the same lock, so it waited for itself forever. The fix
  was to read the property after releasing the lock.
- *Silent traceroute.* Windows `tracert` saw the first router and NetPulse did not. An interleaved test of payload sizes showed
  that a 31-byte text payload never got an answer, while 32 bytes nearly always did.

## 7. Showing the project

[demo.mp4](demo.mp4) is a two-minute recording with narration for applications or as a backup. A three-minute live demo:

1. Overview during live capture: "This is my own traffic, right now." (30 s)
2. Traffic page: open a site, point at the DNS question and the handshake. (40 s)
3. Start a loopback capture and run `traffic_lab.py scan`. The alert pops up. Read its explanation. (60 s)
4. Hosts page: open one address and show who it talks to. Then the Network map. (30 s)
5. One design decision and one bug from section 6. (20 s)

For your resume, change it to what you can defend:

> Built a network monitoring platform (Python, Scapy, FastAPI, PostgreSQL, React) that analyses live traffic, detects port
> scans, floods and spikes with seven rules and an Isolation Forest, and streams results over WebSockets.

## 8. Problems and fixes

| Problem | Fix |
|---|---|
| "The database did not start" | Open Docker Desktop, wait until it says running, run `start.bat` again |
| No interface in the list | Install Npcap from npcap.com, then restart NetPulse |
| "Local Area Connection* 1" is listed as not connected | Normal. Windows creates these Wi-Fi Direct adapters for Mobile hotspot and similar features. They carry no traffic until you use one |
| Capture runs but shows no packets | Choose the interface you are really using, usually Wi-Fi. Set the filter to "All traffic" |
| Ping targets are down but the internet works | Your network blocks ping, as many campuses do. Change `HEALTH_TARGETS` in `.env` |
| No DNS lookups appear | Your browser encrypts DNS. Turn off "secure DNS" for a test, or run `nslookup example.com` |
| Only my own traffic is visible | Expected. Switches and Wi-Fi deliver other people's traffic only to them |
| Docker build fails with "Temporary failure resolving" | The network blocks the DNS server Docker uses. Try another network (a phone hotspot), or remove the `dns` entry in Docker Desktop, Settings, Docker Engine |
| Port 8000 or 5173 is in use | Close the older NetPulse windows |
