![Inspectra: Smart Network Traffic Analyzer](assets/banner.svg)

# Inspectra: Smart Network Traffic Analyzer

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.0.3-000000?logo=flask&logoColor=white)
![Tshark](https://img.shields.io/badge/Capture-Tshark-1679A7?logo=wireshark&logoColor=white)

Inspectra captures network traffic with Tshark, works out which apps and sites are behind it, and shows the results in a Flask dashboard. It reads domain names from DNS queries and TLS SNI fields, so it can identify activity without decrypting any traffic.

| Top domains | Traffic by category |
| :---: | :---: |
| ![Bar chart of the top five domains by request count](static/graph.png) | ![Pie chart of traffic share by category](static/category_pie.png) |

## Contents

- [Features](#features)
- [How it works](#how-it-works)
- [Getting started](#getting-started)
- [Using the dashboard](#using-the-dashboard)
- [Detection rules](#detection-rules)
- [Routes and API](#routes-and-api)
- [Project structure](#project-structure)
- [Security and privacy](#security-and-privacy)
- [Limitations](#limitations)
- [Troubleshooting](#troubleshooting)

## Features

- **Flexible capture:** choose any interface Tshark can see, then capture for 5, 10 or 30 seconds, or until you stop it.
- **App detection:** recognizes services such as YouTube, Netflix, WhatsApp, Instagram, GitHub and Zoom.
- **Traffic categories:** Streaming, Social Media, Messaging, Browsing, Shopping, Cloud/Work, System/Infra and Other.
- **Live dashboard:** packet rate, domain rate, protocol usage, top domains and top apps, refreshed every 5 seconds.
- **Anomaly alerts:** flags possible port scans, unusual domain names and heavy request volumes.
- **Threat score:** a 0 to 100 score rated Safe, Moderate or Risky, with the reasons listed.
- **Device tracking:** app usage and a behavior summary for each source IP.
- **Reports and history:** CSV and PDF export, plus a summary of the last 15 sessions.

## How it works

```mermaid
flowchart LR
    A[Network interface] -->|Tshark| B[PCAP file]
    B --> C[Extract DNS, SNI, IPs and ports]
    C --> D[Classify apps and categories]
    D --> E[Alerts and threat score]
    E --> F[Flask dashboard]
    E --> G[CSV and PDF reports]
```

Each domain is classified in this order:

1. **Domain pattern:** matched against a list of known services.
2. **Destination port:** used as a hint when no pattern matches.
3. **Frequency:** a domain that is still unknown but seen 20 or more times is treated as background infrastructure.

| Component | Technology |
| --- | --- |
| Backend | Python, Flask |
| Capture and parsing | Tshark (Wireshark) |
| Live charts | Chart.js, loaded from a CDN |
| Summary charts | Matplotlib |
| PDF reports | ReportLab |
| Frontend | HTML, CSS, JavaScript |

## Getting started

### Prerequisites

- Python 3.11 or later
- [Wireshark](https://www.wireshark.org/download.html), including Tshark. It must be on your `PATH` or, on Windows, in the default install folder.
- Permission to capture packets. On Windows, run the terminal as Administrator.

Check that Tshark is available and can list your interfaces:

```bash
tshark -D
```

### Installation

```bash
git clone https://github.com/ADARSH-HN/Inspectra.git
cd Inspectra
python -m venv .venv
```

Activate the virtual environment:

```bash
# Windows (PowerShell)
.venv\Scripts\Activate.ps1

# Linux / macOS
source .venv/bin/activate
```

Install the dependencies and start the app:

```bash
pip install -r requirements.txt
python app.py
```

Then open <http://127.0.0.1:5000>.

## Using the dashboard

1. Select a capture interface and a duration, or choose **Manual Stop**.
2. Start the capture.
3. Browse or use apps to generate traffic, and watch the live charts.
4. Stop the capture to run the full analysis. This step is also needed after a timed capture ends.
5. Review the results, then download a CSV or PDF report if you need one.

## Detection rules

The threat score adds points for each condition below:

| Condition | Points |
| --- | ---: |
| One source IP contacts more than 30 destination ports | +40 |
| More than 10 suspicious domains | +30 |
| 1 to 10 suspicious domains | +10 |
| More than 50% of domain hits are uncategorized | +20 |
| At least 3 apps or domains with more than 20 requests each | +10 |

| Score | Level |
| --- | --- |
| 0–30 | Safe |
| 31–70 | Moderate |
| 71–100 | Risky |

A domain is marked suspicious if it is longer than 40 characters, has a label longer than 20 characters, or contains a long random-looking string or run of digits. Legitimate CDN hostnames can match these rules.

To recognize more services, add entries to `CATEGORY_RULES` in [analyzer.py](analyzer.py).

## Routes and API

| Method | Route | Description |
| --- | --- | --- |
| GET | `/` | Dashboard |
| POST | `/start-capture` | Start a capture |
| POST | `/stop-capture` | Stop the capture and analyze it |
| POST | `/clear-results` | Clear the current results |
| GET | `/download-report` | Download the CSV report |
| GET | `/download-report-pdf` | Download the PDF report |
| GET | `/api/live` | Live totals, rates, protocol stats, top apps and domains (JSON) |
| GET | `/api/interfaces` | Available interfaces and the selected one (JSON) |

## Project structure

```text
Inspectra/
├── app.py                 # Flask routes, capture control, reports, history
├── analyzer.py            # Tshark parsing, classification, alerts, scoring, charts
├── assets/banner.svg      # README banner
├── templates/index.html   # Dashboard page
├── static/                # Styles, live dashboard script, generated charts
├── captures/              # Latest PCAP and session history
├── PROJECT_DETAILS.md     # In-depth technical documentation
└── requirements.txt       # Python dependencies
```

## Security and privacy

- **Get permission first.** Only capture traffic on networks and devices you own or are authorized to monitor.
- **Treat captures as sensitive.** PCAP files can reveal browsing activity, IP addresses and unencrypted data. Avoid committing or sharing them.
- **Do not expose the app.** `app.py` runs Flask in debug mode on `0.0.0.0` with no login, so other devices on your network may be able to reach it. On a shared network, change the host to `127.0.0.1` and set `debug=False`.

## Limitations

- A normal Wi-Fi adapter mostly sees traffic to and from your own machine, not every device on the network.
- Encrypted DNS, Encrypted Client Hello and cached DNS lookups can hide domains.
- App detection is only as good as the domain rules.
- Alerts and threat scores are heuristics, not proof of an attack.

## Troubleshooting

| Problem | What to try |
| --- | --- |
| `tshark was not found` | Install Wireshark with Tshark, add it to `PATH`, then restart the terminal. |
| No interfaces, or permission denied | Run the terminal as Administrator and check that `tshark -D` works. |
| No domains found | Capture for longer, check the selected interface, and open several new sites. |
| Empty or inconsistent results | The capture file may be incomplete. Start a new capture. |
| Live charts are blank | Check your internet connection, since Chart.js loads from a CDN. |
| PDF export fails | Run `pip install -r requirements.txt` in the active environment. |

## License

This is an educational and demo project. No open-source license has been specified.
