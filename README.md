# SentinelX — Intelligent Network Intrusion Detection and Threat Monitoring Platform

SentinelX is a lightweight, modular **Network Intrusion Detection System (NIDS)** and **Security Operations Center (SOC)** triage platform built with **Suricata IDS**, **Python**, **Pandas**, **SQLite**, **Plotly**, and **Streamlit**.

Designed for authorized network monitoring, controlled laboratory testing, and SOC analyst workflows, SentinelX combines signature-based Suricata inspection with stateful Python behavioral analytics, multi-alert incident correlation, transparent threat risk scoring, offline PCAP/PCAPNG analysis, and exportable SOC reports.

---

## Key Features

- **Real Suricata IDS Integration**: Enumerates local network interfaces, starts/stops Suricata on authorized interfaces, validates custom rules (`suricata -T`), and incrementally tails Suricata `eve.json` logs.
- **Hybrid Detection Engine**: Clearly distinguishes **Suricata Signature** matches from **Python Behavioral** multi-event sliding-window detections across 7 threat categories:
  1. Port Scanning (rapid multi-port probing)
  2. TCP SYN Flood Indicators (abnormal SYN bursts)
  3. Suspicious DNS Activity (high-risk TLDs, long/high-entropy DGA-like labels, query bursts)
  4. Brute-Force Indicators (repeated connection attempts to SSH, RDP, FTP, Telnet, VNC)
  5. Suspicious HTTP Traffic (safe lab test patterns for SQLi, directory traversal, XSS, scanner User-Agents)
  6. ICMP Flood Indicators (high-volume ICMP echo bursts)
  7. High-Risk Port Activity (configurable ports such as 23, 445, 1433, 3389, 4444, 5900)
- **Attack Correlation Engine**: Groups related alerts sharing a source IP within a configurable time window into unified Security Incidents (explicitly noting that correlation indicates suspicious activity patterns, not confirmed exploitation).
- **Transparent Threat Risk Scoring (0–100)**: Calculates an itemized triage priority score (`Low Risk`, `Medium Risk`, `High Risk`, `Critical Risk`) from alert severity, volume, repetition frequency, category diversity, and correlated incident activity.
- **Custom IDS Rule Management**: View rules by category, enable/disable rules, validate and add new custom rules (`SID >= 1000000`), and maintain automatic `custom.rules.bak` backups before any edit.
- **Advanced Alert Management**: Search, multi-facet filtering (severity, category, source IP, status, UTC date range), triage status updates (`New`, `Investigated`, `False Positive`), and persistent SQLite analyst notes.
- **IP Threat Intelligence**: Local Private/Public/Loopback/Reserved classification with optional VirusTotal v3 API enrichment and SQLite caching. Never requires an API key and never uploads private IPs or captured payloads externally.
- **Offline PCAP / PCAPNG Analyzer**: Strictly separated from live traffic; supports `suricata -r` when installed with automatic Scapy packet inspection fallback.
- **Isolated Demo Mode (`SIMULATED`)**: Generates realistic normal and attack telemetry completely separated from live and PCAP datasets so the full SOC workflow can be demonstrated without admin privileges or live Suricata capture.
- **SOC Reporting**: Export executive summaries and alert tables as **PDF**, **Markdown**, **CSV**, and **JSON**.

---

## System Architecture

```mermaid
flowchart LR
    NIC["Authorized Network Interface"] --> SURI["Suricata IDS Engine<br/>(custom.rules)"]
    PCAP["Uploaded PCAP / PCAPNG"] --> SURI
    PCAP --> SCAPY["Scapy Offline Fallback"]
    DEMO["Demo Mode Generator<br/>(SIMULATED)"] --> EP["Event Processor<br/>(EVE JSON Normalizer)"]
    SURI -->|eve.json| EP
    SCAPY --> EP

    EP --> TD["Hybrid Threat Detector<br/>(Suricata Signatures + Python Behavioral)"]
    TD --> CORR["Attack Correlation Engine"]
    CORR --> RISK["Threat Risk Scoring (0–100)"]
    TD --> DB["SQLite Database<br/>(Isolated live / demo / pcap)"]
    CORR --> DB
    INTEL["IP Intelligence Service<br/>(Local Scope + Optional VT v3)"] --> DB

    DB --> UI["Streamlit Dark SOC Dashboard<br/>(10 Pages + Plotly Visuals + Reports)"]
```

---

## How Suricata Works in SentinelX

1. **Packet Capture & Protocol Parsing**: Suricata inspects packets on an authorized network interface (live mode) or from a capture file (`-r` offline mode), decoding L3/L4 headers (IP, TCP, UDP, ICMP) and application-layer protocols (DNS, HTTP, TLS, SSH).
2. **Signature Matching**: Packets and application streams are evaluated against `rules/custom.rules`. Matching rules emit structured JSON `alert` records into `logs/eve.json`.
3. **EVE JSON Telemetry**: Suricata writes normalized flow, DNS, HTTP, and alert events as newline-delimited JSON in `eve.json`.
4. **SentinelX Ingestion & Behavioral Correlation**: `EventProcessor` incrementally reads new EVE lines without re-reading prior history, passes them to `ThreatDetector` for signature extraction + multi-event behavioral analytics, and correlates multi-vector alerts into scored incidents stored in SQLite.

---

## Technology Stack

- **Detection Engine**: Suricata IDS, Custom Suricata Rules, Python Behavioral Analytics
- **Backend**: Python 3, Pandas, SQLite (WAL mode), JSON, Scapy, psutil
- **Frontend**: Streamlit, Plotly, Custom Dark SOC CSS
- **Reporting & Enrichment**: fpdf2 (PDF), Requests (optional VirusTotal v3 API)
- **Testing**: Pytest

---

## Project Structure

```text
SentinelX/
├── app.py                          # Main Streamlit SOC entry point (10 pages)
├── requirements.txt                # Python dependencies
├── .env.example                    # Environment variable template
├── .gitignore
├── README.md
├── config/
│   └── settings.py                 # Paths, thresholds, risk weights, recommendations
├── core/
│   ├── suricata_manager.py         # Suricata binary discovery, live/PCAP runs, rule backups
│   ├── event_processor.py          # EVE JSON parser, tailer, Scapy fallback, Demo generator
│   ├── threat_detector.py          # Signature extraction + Python behavioral rules
│   ├── attack_correlation.py       # Source-IP & time-window incident correlation
│   ├── risk_scoring.py             # Transparent 0–100 triage risk scoring
│   └── ip_intelligence.py          # Local IP scope + optional VirusTotal v3 + SQLite cache
├── dashboard/
│   ├── theme.py                    # Dark navy/cyan SOC CSS, KPI cards, Plotly theme
│   ├── overview.py                 # Page 1: SOC Overview (9 KPIs + 7 Plotly charts)
│   ├── monitoring.py               # Page 2: Live Network Monitoring & Demo controls
│   ├── detection.py                # Page 3: Intrusion Detection (Signature vs Behavioral)
│   ├── alerts.py                   # Page 4: Security Alerts search, filter & triage
│   ├── incidents.py                # Page 5: Incident Investigation & Risk Gauge
│   ├── rules.py                    # Page 6: Custom IDS Rule Management & Backups
│   ├── intelligence.py             # Page 7: IP Threat Intelligence
│   ├── pcap_analyzer.py            # Page 8: Offline PCAP/PCAPNG Analyzer
│   ├── reports.py                  # Page 9: PDF / Markdown / CSV / JSON Reports
│   └── settings_about.py           # Page 10: Diagnostics, Thresholds & Ethics
├── database/
│   └── db_manager.py               # SQLite schema & strict live/demo/pcap isolation
├── rules/
│   ├── custom.rules                # Custom lab & defensive Suricata rules
│   └── custom.rules.bak            # Automatic backup snapshot
├── sample_data/
│   └── demo_events.json            # Generated synthetic EVE sample telemetry
├── logs/                           # Suricata EVE logs directory
├── tests/                          # Automated Pytest suite
└── utils/
    ├── helpers.py                  # Validation, sanitization, rule parser, entropy
    └── report_generator.py         # PDF, Markdown, CSV, JSON generators
```

---

## Installation & Setup

### 1. Clone and Create a Virtual Environment

```bash
git clone https://github.com/<your-username>/SentinelX.git
cd SentinelX
python -m venv .venv
```

Activate the virtual environment:

- **Windows (PowerShell)**:
  ```powershell
  .\.venv\Scripts\Activate.ps1
  ```
- **Linux / macOS**:
  ```bash
  source .venv/bin/activate
  ```

### 2. Install Python Dependencies

```bash
pip install -r requirements.txt
```

### 3. Configure Environment Variables (Optional)

```bash
cp .env.example .env
```
Edit `.env` only if you want optional VirusTotal IP enrichment (`VIRUSTOTAL_API_KEY`) or custom Suricata paths. **No API key is required for core SentinelX operation.**

---

## Suricata Installation (Live Monitoring)

### Windows Compatibility & Setup
1. Install **Npcap** (https://npcap.com/) with WinPcap API-compatible mode enabled (required for packet capture on Windows).
2. Download and install **Suricata for Windows** from https://suricata.io/download/ (default path: `C:\Program Files\Suricata\suricata.exe`).
3. Verify installation:
   ```powershell
   "C:\Program Files\Suricata\suricata.exe" -V
   ```
4. Launch PowerShell **as Administrator** when running live interface monitoring.

### Linux / Kali Linux Setup
```bash
sudo apt update
sudo apt install -y suricata
suricata -V
```
To run live capture, execute SentinelX with appropriate capture capabilities or `sudo` on an authorized interface (e.g., `eth0`, `wlan0`, or `lo` for local lab testing).

### Lightweight Low-RAM Sensor Mode
If your laptop has limited RAM, you can run Suricata independently in the terminal (`suricata -i <interface> -S rules/custom.rules -l logs/`) and use **Live Network Monitoring -> External EVE JSON Stream** in SentinelX to ingest `logs/eve.json` without spawning Suricata from the UI.

---

## Running SentinelX

Start the Streamlit SOC dashboard:

```bash
streamlit run app.py
```

Open the URL displayed in your terminal (typically `http://localhost:8501`).

### Using Demo Mode (No Admin Rights or Suricata Required)
1. In the left sidebar, keep **Telemetry Scope** set to **Demo Mode (SIMULATED)**.
2. Click **Load Simulated SOC Data** (or open **Live Network Monitoring -> Demo Mode (SIMULATED)** and click **Generate & Load Simulated SOC Dataset**).
3. Explore **SOC Overview**, **Intrusion Detection**, **Security Alerts**, **Incident Investigation**, and **Reports**. All simulated records are explicitly labeled `[SIMULATED]` and never mixed with live capture data.

### Enabling Live Monitoring
1. Ensure Suricata (and Npcap on Windows) is installed and run your terminal with elevated privileges.
2. Switch **Telemetry Scope** in the sidebar to **Live Monitoring**.
3. Go to **Live Network Monitoring -> Live Sensor Control**, select an authorized interface, and click **Start Suricata Monitoring**.
4. Enable **Auto-refresh Live Telemetry (5s)** in the sidebar or click **Poll Live EVE Log Now**.

---

## Custom IDS Rules Explanation

Custom rules are stored in `rules/custom.rules` using SID range `1000001+` to prevent collisions with Emerging Threats rulesets:

| SID | Category | Description |
|---|---|---|
| `1000001` | Port Scanning | Detects rapid TCP SYN probing across ports (`threshold: type both, track by_src, count 10, seconds 30`) |
| `1000002` | TCP SYN Flood | Flags high-volume TCP SYN bursts targeting `$HOME_NET` |
| `1000003`–`1000004` | Suspicious DNS | Inspects `dns.query` for high-risk TLDs (`.xyz`, `.top`) in lab tests |
| `1000005`–`1000006` | Brute-Force Attempt | Threshold alerts on repeated SYN connections to SSH (`22`) and RDP (`3389`) |
| `1000007`–`1000009` | Suspicious HTTP | Detects directory traversal (`../`), SQLi test patterns, and scanner User-Agents |
| `1000010` | ICMP Flood | Detects excessive ICMP Echo Request packets |
| `1000011`–`1000012` | High-Risk Port Activity | Flags traffic to port `4444` and plaintext Telnet (`23`) |

Before any rule is toggled or added through **IDS Rule Management**, SentinelX automatically creates a backup at `rules/custom.rules.bak` and validates syntax (plus `suricata -T` when Suricata is installed).

---

## Example Detection Scenarios

1. **Multi-Stage Reconnaissance + Brute Force**: An external IP probes 15 destination ports on an internal host (`Port Scanning`), launches a rapid SYN burst (`TCP SYN Flood`), and repeatedly connects to SSH port 22 (`Brute-Force Attempt`). SentinelX correlates these into a single `Critical Risk` incident (`100/100`) with itemized triage rationale.
2. **Suspicious DNS Beaconing Indicator**: An internal workstation queries high-entropy `.xyz`/`.top` domains (`Suspicious DNS`). SentinelX flags both the domain heuristic and recommends inspecting endpoint DNS resolver logs.
3. **Offline PCAP Forensics**: Uploading a `.pcap` or `.pcapng` capture in **PCAP Analyzer** extracts protocol breakdowns, communication pairs, and behavioral/signature alerts in an isolated `pcap` scope.

---

## Running Automated Tests

```bash
pytest -v
```

---

## Screenshots

Add screenshots of your running platform in `docs/screenshots/` after launching Demo Mode:
- `docs/screenshots/01_soc_overview.png` — SOC Overview KPIs and 7 Plotly visualizations
- `docs/screenshots/02_incident_investigation.png` — Attack Correlation & Risk Score Gauge
- `docs/screenshots/03_security_alerts.png` — Alert Triage & Analyst Notes
- `docs/screenshots/04_pcap_analyzer.png` — Offline PCAP Protocol & Threat Analysis

---

## Limitations

- **Live Capture Permissions**: Live interface capture requires Suricata, Npcap (Windows), and Administrator/root privileges.
- **Encrypted Payloads**: Signature inspection of TLS-encrypted payloads is limited to metadata (ports, handshakes, SNI/DNS) unless TLS termination is configured externally.
- **Heuristic False Positives**: Threshold-based behavioral rules (e.g., high-rate port activity or DNS bursts) can trigger on authorized scanners or CDN traffic and should be tuned per environment.
- **No Active Prevention**: SentinelX is strictly a passive detection and triage tool; it does not block traffic or modify firewall rules.

## Future Improvements

- Real-time WebSocket / asyncio log streaming worker for sub-second dashboard updates.
- GeoIP database (MaxMind GeoLite2) offline enrichment for source/destination mapping.
- JA3/JA4 TLS fingerprint anomaly detection and Sigma rule export.
- Multi-sensor central SQLite/PostgreSQL aggregation for distributed lab nodes.

---

## Security & Ethical Use

SentinelX is developed strictly for **authorized defensive monitoring, education, and controlled lab testing**. Do not deploy against networks without explicit ownership or written authorization.
---
##SCREENSHOTS

![](p21.png)
![](p22.png)
![](p23.png)
![](p24.png)
![](p25.png)
![](p26.png)
![](p27.png)



