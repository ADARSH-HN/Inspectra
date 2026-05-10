# Smart Network Traffic Analyzer - Complete Project Details

## 1. Project Purpose

This project is a practical, end-to-end mini Network Traffic Analysis (NTA) system for educational and prototype use. It captures packet data from a selected host interface, extracts domain-level signals, performs multi-signal app inference, assigns threat posture, and presents findings through a live dashboard.

The project sits at the intersection of:

- Networking fundamentals
- Traffic visibility and packet analysis
- Lightweight behavioral analytics
- Security anomaly heuristics
- Data visualization

## 2. High-Level Architecture

The system follows a capture -> parse -> analyze -> visualize pipeline:

1. Capture Layer:
   - Tshark captures packets to PCAP (`captures/latest_capture.pcap`).
2. Parsing Layer:
   - Tshark reads PCAP and extracts protocol fields (`dns.qry.name`, `tls.handshake.extensions_server_name`, IPs, ports, protocol markers).
3. Analysis Layer:
   - Domain normalization, grouping, classification, counters, behavior inference, suspicious/intrusion heuristics.
4. Presentation Layer:
  - Flask renders dashboard and serves API endpoints.
  - Chart.js renders live streaming graphs in the browser.
  - Matplotlib generates summary image charts.
  - ReportLab generates PDF reports.

## 3. File-by-File Breakdown

### `app.py`

Responsibilities:

- Initializes Flask app.
- Defines core file paths and directories.
- Manages capture state (running process, timestamps, duration).
- Exposes routes for:
  - Start capture (`/start-capture`)
  - Stop + analyze (`/stop-capture`)
  - Clear results (`/clear-results`)
  - Download CSV (`/download-report`)
  - Download PDF (`/download-report-pdf`)
  - Live snapshot API (`/api/live`)
  - Interface list API (`/api/interfaces`)
- Stores latest in-memory result payload.
- Maintains recent run history in `captures/history.json`.

Notable behavior:

- Removes stale `latest_capture.pcap` before starting a new capture.
- Supports runtime interface selection from detected Tshark interfaces.
- Supports manual stop and optional max duration.
- Gracefully updates user-visible status messages.

### `analyzer.py`

Responsibilities:

- Resolves Tshark binary path.
- Lists capture interfaces via `tshark -D`.
- Starts/stops capture subprocess safely.
- Extracts fields from PCAP through Tshark commands.
- Normalizes and groups domains.
- Classifies traffic into category/app buckets using domain + port + frequency signals.
- Computes analytics and security-oriented heuristics.
- Computes session threat score and level.
- Generates bar and pie charts.

Core functions:

- Capture/process control:
  - `start_capture_process`, `stop_capture_process`
- Extraction:
  - `_run_tshark_field_extract`
  - `_run_tshark_multi_field_extract`
  - `extract_domain_records`
- Analysis:
  - `analyze_pcap`, `build_device_tracking`, `protocol_breakdown`
  - `detect_suspicious_domains`, `detect_intrusion_alerts`
  - `infer_usage_behavior`, `compute_threat_score`
- Orchestration:
  - `analyze_existing_capture`
  - `run_capture_and_analysis`

### `templates/index.html`

Responsibilities:

- Main dashboard structure.
- Capture controls and status display (includes interface selector).
- Metrics panels and tables:
  - Packet count
  - Domain counts
  - Top apps used
  - Top categories/domains
  - Device-wise tracking
  - Threat score
  - Intrusion/suspicious alerts
  - Protocol analysis
- Live chart rendering and history section.

### `static/style.css`

Responsibilities:

- Visual styling for dashboard cards, grid layout, buttons, tables, badges, alerts, and charts.

### `static/app.js`

Responsibilities:

- Polls `/api/live` during active capture.
- Updates live metrics and lists in near real time.
- Renders live time-series charts (requests/s, domains/s, protocol trends).
- Renders top apps bar chart.

### `captures/history.json`

Responsibilities:

- Keeps recent summary snapshots from completed runs.
- Stores timestamp, packet/domain counters, and top category.

### `requirements.txt`

Dependencies:

- `Flask`
- `matplotlib`
- `reportlab`

## 4. Data Flow in Detail

### Step A: Capture Start

- User selects interface and clicks Start.
- Flask route validates capture state.
- Stale PCAP is removed when possible.
- Tshark process starts on selected interface and writes to PCAP.

### Step B: Live Monitoring

- Frontend polls `/api/live`.
- Backend analyzes current PCAP snapshot without chart regeneration.
- API returns compact real-time metrics and rates:
  - packet rate (packets/s)
  - domain hit rate (hits/s)
  - protocol totals
  - top apps/domains

### Step C: Stop and Analyze

- User clicks Stop + Analyze.
- Tshark process receives stop signal.
- Backend parses domains and protocol stats from PCAP.
- Heuristics generate alerts and behavior summary.
- Threat scoring and app-level aggregation are computed.
- Charts are regenerated.
- Results are stored in `latest_result` and history updated.

### Step D: Export

- CSV report serializes grouped domain, category, and count.
- PDF report includes summary, threat score, top entries, and chart images.

## 5. Theory Behind Core Concepts

## 5.1 Packet Capture (PCAP)

- Network interfaces transmit/receive frames and packets.
- Packet capture tools write observed packets into a PCAP/PCAPNG file.
- Analysis can be done offline repeatedly against captured files.

Practical constraints:

- Visibility depends on capture point (host vs router vs mirrored switch port).
- Wi-Fi encryption and NIC mode can limit what is observable.

## 5.2 DNS and TLS SNI as Domain Signals

DNS query name (`dns.qry.name`):

- Indicates the domain a client is trying to resolve.
- Good for intent visibility when DNS is plaintext.

TLS SNI (`tls.handshake.extensions_server_name`):

- Carries requested hostname during TLS handshake in many cases.
- Useful even when payload content is encrypted.

Limitations:

- Encrypted DNS (DoH/DoT) can hide DNS domain queries.
- Newer TLS privacy features may reduce hostname visibility.

## 5.3 Domain Normalization and Grouping

Raw extracted values can include noise or format variation. The project:

- Lowercases and trims labels.
- Filters obviously invalid values.
- Groups subdomains into base-like domains for readable aggregation.

Why this matters:

- Reduces dimensionality.
- Produces interpretable top-domain output.

## 5.4 Multi-Signal Classification

The project uses curated mapping rules and multiple weak signals together:

- Domain patterns (DNS and TLS SNI)
- Destination port hints
- Frequency-based refinement for repeated unknown domains

Benefits:

- Fast and deterministic.
- Easy to understand and edit.
- Better than domain-only classification in noisy captures.

Tradeoffs:

- Requires rule maintenance.
- Unknown domains fall into `Other`.

## 5.5 Behavioral Inference

Behavior inference uses category dominance and messaging templates.

Examples:

- Streaming dominant -> likely media consumption.
- Browsing/Cloud dominant -> likely productivity or general browsing.
- Social/Messaging dominant -> likely social communication activity.

Recent robustness improvement:

- If `Other` dominates, inference now tries to describe top known category and separately notes uncategorized share.

## 5.6 Anomaly and Intrusion Heuristics

Implemented heuristics include:

- High request volume from one source IP.
- Repeated unknown domain activity.
- Many destination ports contacted by one source (port scan indicator).
- High-traffic grouped domain threshold alerts.
- Suspicious domain lexical patterns (long/random labels, heavy digits).

Threat score model:

- Weighted scoring from heuristic indicators.
- Level mapping:
  - Safe
  - Moderate
  - Risky

Important note:

- These are heuristic indicators, not definitive intrusion proof.
- False positives are expected and should be tuned via thresholds/context.

## 5.7 Protocol Distribution

The analyzer estimates packet share by protocol filters:

- HTTP requests
- TLS/443 as HTTPS proxy signal
- DNS
- TCP
- UDP

This helps create a coarse traffic profile of activity mix.

## 5.8 Live Telemetry Charts

The frontend continuously polls live backend metrics and appends datapoints into Chart.js datasets.

Live graphs currently include:

- Requests per second
- Domains per second
- Protocol usage over time
- Top apps bar chart (session result)

## 6. Reliability and Error Handling

The project includes resilience mechanisms:

- Graceful handling of missing Tshark binary.
- Retry logic for recently stopped captures.
- Tolerance for common partial/corrupt PCAP read patterns.
- Defensive fallbacks for UI status messaging.
- Graceful fallback if optional PDF dependency is unavailable.

Known fragilities:

- Very short captures may provide too little data.
- Abrupt process interruption can still yield low-quality snapshots.

## 7. Security and Privacy Considerations

Because packet analysis can expose sensitive metadata:

- Use only on networks/devices you are authorized to monitor.
- Do not collect/store data longer than necessary.
- Avoid exporting or sharing raw captures without policy controls.
- Inform users if running in organizational environments.

## 8. Performance Considerations

Current design characteristics:

- Re-analyzes PCAP snapshots for each live poll.
- Uses subprocess Tshark invocations frequently.
- Suitable for small-to-medium educational workloads.

Scaling ideas:

- Incremental parsing pipeline.
- Background worker queue for analysis jobs.
- Persistent metrics store (SQLite/Postgres).
- Cached aggregates for live dashboard updates.

## 9. Language and Framework Choices

- Python:
  - Quick prototyping, strong ecosystem for scripting and analysis.
- Flask:
  - Minimal web framework, simple route-based server architecture.
- Matplotlib:
  - Reliable chart generation for server-side images.
- Chart.js:
  - Lightweight browser-side live graph rendering.
- ReportLab:
  - Programmatic PDF report generation.
- Tshark:
  - Robust protocol parser and field extractor with broad protocol support.

## 10. Why This Design Works for Learning

This project is a strong educational architecture because it demonstrates:

- Real packet capture workflows.
- Multi-stage data processing and enrichment.
- Translating low-level packet data to high-level behavior summaries.
- Building a user-facing analytics dashboard from system telemetry.

## 11. Current Limitations and Scope Boundaries

- Not a full IDS/IPS.
- Not a network-wide monitor unless capture point is upgraded.
- Classification is rule-driven, not ML-driven.
- Domain visibility is constrained by modern encryption/privacy trends.

## 12. Suggested Roadmap

1. Interface selection and discovery in UI.
2. Configurable thresholds and category rules in JSON/YAML.
3. Better domain canonicalization using public suffix list.
4. Store raw metrics and run metadata in a database.
5. Introduce auth and role-based access if deployed beyond local machine.
6. Optional ML-based anomaly scoring on top of heuristics.
7. Alert channels (email/webhook/Slack) for high-severity events.

## 13. Quick Operational Checklist

Before run:

- Tshark installed and accessible.
- Terminal privileges sufficient for capture.
- Correct interface selected/configured.

During run:

- Capture for enough time to generate meaningful traffic.
- Mix traffic types (browsing, streaming, messaging) for better classification.

After run:

- Review uncategorized domains.
- Extend rules for your environment.
- Validate suspicious alerts manually before action.

## 14. Conclusion

The Smart Network Traffic Analyzer is a practical prototype that demonstrates how to convert packet-level telemetry into human-readable activity and anomaly insights. It balances implementation simplicity with meaningful analytics, making it suitable for learning, demos, and incremental extension into a more production-grade monitoring tool.
