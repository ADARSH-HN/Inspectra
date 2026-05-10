import os
import re
import signal
import shutil
import subprocess
import time
from collections import Counter
from datetime import datetime

import matplotlib

# Use a non-GUI backend so charts can be generated on headless systems.
matplotlib.use("Agg")
import matplotlib.pyplot as plt


CATEGORY_RULES = [
    ("Streaming", "YouTube", ["youtube.com", "googlevideo.com", "ytimg.com", "youtu.be"]),
    ("Streaming", "Netflix", ["netflix.com", "nflxvideo.net", "nflximg.net"]),
    ("Streaming", "Prime Video", ["primevideo.com", "amazonvideo.com"]),
    ("Streaming", "Spotify", ["spotify.com", "scdn.co"]),
    ("Social Media", "Instagram", ["instagram.com", "cdninstagram.com", "ig.me"]),
    ("Social Media", "Facebook", ["facebook.com", "fbcdn.net", "messenger.com"]),
    ("Social Media", "X", ["twitter.com", "x.com", "twimg.com"]),
    ("Social Media", "Reddit", ["reddit.com", "redd.it", "redditmedia.com"]),
    ("Messaging", "WhatsApp", ["whatsapp.com", "whatsapp.net"]),
    ("Messaging", "Telegram", ["telegram.org", "t.me"]),
    ("Messaging", "Discord", ["discord.com", "discord.gg", "discordapp.com"]),
    ("Browsing", "Google", ["google.com", "gstatic.com", "googleapis.com"]),
    ("Browsing", "Microsoft", ["microsoft.com", "msn.com"]),
    ("Browsing", "Mozilla", ["mozilla.org", "firefox.com"]),
    ("Browsing", "Bing", ["bing.com", "microsoft.com"]),
    ("Shopping", "Amazon", ["amazon.com", "amazon.in", "amazonaws.com"]),
    ("Shopping", "Flipkart", ["flipkart.com"]),
    ("Cloud/Work", "GitHub", ["github.com", "githubusercontent.com"]),
    ("Cloud/Work", "Microsoft 365", ["office.com", "live.com", "sharepoint.com"]),
    ("Cloud/Work", "Zoom", ["zoom.us"]),
    ("Cloud/Work", "Google Workspace", ["googleusercontent.com", "gvt1.com"]),
    ("System/Infra", "CDN/Infra", ["cloudflare.com", "cloudfront.net", "akamaiedge.net", "akamaihd.net", "fastly.net"]),
]

PORT_APP_RULES = [
    ("Messaging", "Android Push Service", {5228, 5229, 5230}),
    ("Messaging", "STUN/VoIP", {3478, 3479, 3480}),
    ("Streaming", "RTMP Streaming", {1935}),
    ("Cloud/Work", "HTTPS Service", {443}),
]


COMMON_TSHARK_PATHS = [
    r"C:\\Program Files\\Wireshark\\tshark.exe",
    r"C:\\Program Files (x86)\\Wireshark\\tshark.exe",
]

SUSPICIOUS_DOMAIN_REGEX = [
    re.compile(r"[a-z0-9]{20,}"),
    re.compile(r"\d{6,}"),
]


def _is_recoverable_capture_read_error(details):
    """Return True for partial/corrupt capture read errors we can recover from."""
    message = (details or "").lower()
    known_markers = [
        "cut short in the middle of a packet",
        "appears to be damaged or corrupt",
        "total block length 0",
        "less than the minimum block size",
    ]
    return any(marker in message for marker in known_markers)


def find_tshark_executable():
    """Find tshark from PATH first, then common Windows install locations."""
    tshark_in_path = shutil.which("tshark")
    if tshark_in_path:
        return tshark_in_path

    for path in COMMON_TSHARK_PATHS:
        if os.path.exists(path):
            return path

    return None


def list_capture_interfaces():
    """Return available capture interfaces from `tshark -D`."""
    tshark_path = find_tshark_executable()
    if not tshark_path:
        return []

    result = subprocess.run([tshark_path, "-D"], capture_output=True, text=True)
    if result.returncode != 0:
        return []

    interfaces = []
    for line in (result.stdout or "").splitlines():
        cleaned = line.strip()
        if not cleaned or "." not in cleaned:
            continue

        index, label = cleaned.split(".", 1)
        idx = index.strip()
        name = label.strip()
        if idx and name:
            interfaces.append({"id": idx, "name": name})

    return interfaces


def capture_packets(interface_name, duration_seconds, pcap_file):
    """Capture packets using tshark and write them to a pcap file."""
    tshark_path = find_tshark_executable()
    if not tshark_path:
        raise FileNotFoundError(
            "tshark was not found. Install Wireshark and ensure tshark is available in PATH."
        )

    os.makedirs(os.path.dirname(pcap_file), exist_ok=True)

    command = [
        tshark_path,
        "-i",
        interface_name,
        "-a",
        f"duration:{duration_seconds}",
        "-w",
        pcap_file,
        "-q",
    ]

    result = subprocess.run(command, capture_output=True, text=True)

    if result.returncode != 0:
        stderr = (result.stderr or "").strip()
        stdout = (result.stdout or "").strip()
        details = stderr if stderr else stdout
        raise RuntimeError(f"Capture failed: {details}")


def start_capture_process(interface_name, pcap_file, max_duration_seconds=None):
    """Start an ongoing tshark capture process and return the process handle."""
    tshark_path = find_tshark_executable()
    if not tshark_path:
        raise FileNotFoundError(
            "tshark was not found. Install Wireshark and ensure tshark is available in PATH."
        )

    os.makedirs(os.path.dirname(pcap_file), exist_ok=True)

    command = [
        tshark_path,
        "-i",
        interface_name,
    ]

    if max_duration_seconds and max_duration_seconds > 0:
        command.extend(["-a", f"duration:{max_duration_seconds}"])

    command.extend([
        "-w",
        pcap_file,
        "-q",
    ])

    popen_kwargs = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
    }

    if os.name == "nt":
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP

    process = subprocess.Popen(command, **popen_kwargs)

    return process


def stop_capture_process(process, timeout_seconds=6):
    """Stop a running tshark process safely."""
    if process is None:
        return

    if process.poll() is not None:
        return

    # On Windows, CTRL_BREAK_EVENT lets tshark close capture files cleanly.
    if os.name == "nt":
        try:
            process.send_signal(signal.CTRL_BREAK_EVENT)
        except Exception:
            process.terminate()
    else:
        process.terminate()

    try:
        process.wait(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=2)


def _run_tshark_field_extract(pcap_file, field_name, display_filter):
    """Extract a single tshark field from a pcap file and return cleaned values."""
    tshark_path = find_tshark_executable()
    if not tshark_path:
        raise FileNotFoundError("tshark was not found while reading pcap.")

    command = [
        tshark_path,
        "-r",
        pcap_file,
        "-Y",
        display_filter,
        "-T",
        "fields",
        "-e",
        field_name,
    ]

    result = subprocess.run(command, capture_output=True, text=True)

    if result.returncode != 0:
        stderr = (result.stderr or "").strip()
        stdout = (result.stdout or "").strip()
        details = stderr if stderr else stdout

        # For partial/corrupt files, accept any partial output and continue.
        if not _is_recoverable_capture_read_error(details):
            raise RuntimeError(f"Field extraction failed for {field_name}: {details}")

    values = []
    for line in (result.stdout or "").splitlines():
        # Some lines can contain multiple values separated by commas.
        for part in line.split(","):
            domain = normalize_domain(part)
            if domain:
                values.append(domain)
    return values


def _run_tshark_multi_field_extract(pcap_file, fields, display_filter=None):
    """Extract multiple fields at once and return rows as string lists."""
    tshark_path = find_tshark_executable()
    if not tshark_path:
        raise FileNotFoundError("tshark was not found while reading pcap.")

    command = [tshark_path, "-r", pcap_file]
    if display_filter:
        command.extend(["-Y", display_filter])

    command.extend(["-T", "fields", "-E", "separator=/t"])

    for field in fields:
        command.extend(["-e", field])

    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        stderr = (result.stderr or "").strip()
        stdout = (result.stdout or "").strip()
        details = stderr if stderr else stdout

        # Permit partial parsing on truncated/corrupt files rather than failing all analysis.
        if not _is_recoverable_capture_read_error(details):
            raise RuntimeError(f"Field extraction failed: {details}")

    rows = []
    for line in (result.stdout or "").splitlines():
        rows.append(line.split("\t"))

    return rows


def normalize_domain(value):
    """Normalize domain-like values before analysis."""
    if not value:
        return None

    domain = value.strip().lower().strip(".")
    if not domain:
        return None

    # Filter obvious invalid values.
    if " " in domain or "/" in domain:
        return None

    return domain


def get_base_domain(domain):
    """Convert subdomains to a cleaner base domain-like key."""
    parts = domain.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return domain


def classify_and_group_domain(domain, dst_port=None):
    """Return category and grouped display key using domain and port signals."""
    for category, app_name, patterns in CATEGORY_RULES:
        if any(pattern in domain for pattern in patterns):
            return category, app_name

    if dst_port is not None:
        for category, app_name, known_ports in PORT_APP_RULES:
            if dst_port in known_ports:
                return category, app_name

    return "Other", get_base_domain(domain)


def extract_domain_records(pcap_file):
    """Extract DNS/TLS domain records with source and destination IPs."""
    rows = _run_tshark_multi_field_extract(
        pcap_file=pcap_file,
        fields=[
            "ip.src",
            "ip.dst",
            "tcp.dstport",
            "udp.dstport",
            "dns.qry.name",
            "tls.handshake.extensions_server_name",
        ],
        display_filter="dns.qry.name || tls.handshake.extensions_server_name",
    )

    records = []
    for row in rows:
        padded = row + [""] * (6 - len(row))
        src_ip, dst_ip, tcp_dst, udp_dst, dns_domain, tls_domain = (
            padded[0],
            padded[1],
            padded[2],
            padded[3],
            padded[4],
            padded[5],
        )

        dst_port = None
        try:
            dst_port = int((tcp_dst or udp_dst or "").strip())
        except ValueError:
            dst_port = None

        normalized_dns = normalize_domain(dns_domain)
        normalized_tls = normalize_domain(tls_domain)

        if normalized_dns:
            category, group_key = classify_and_group_domain(normalized_dns, dst_port=dst_port)
            records.append(
                {
                    "src_ip": src_ip or "Unknown",
                    "dst_ip": dst_ip or "Unknown",
                    "dst_port": dst_port,
                    "domain": normalized_dns,
                    "group_key": group_key,
                    "source": "DNS",
                    "category": category,
                }
            )

        if normalized_tls:
            category, group_key = classify_and_group_domain(normalized_tls, dst_port=dst_port)
            records.append(
                {
                    "src_ip": src_ip or "Unknown",
                    "dst_ip": dst_ip or "Unknown",
                    "dst_port": dst_port,
                    "domain": normalized_tls,
                    "group_key": group_key,
                    "source": "TLS SNI",
                    "category": category,
                }
            )

    return records


def count_total_packets(pcap_file):
    rows = _run_tshark_multi_field_extract(pcap_file=pcap_file, fields=["frame.number"])
    return len(rows)


def count_packets_by_filter(pcap_file, display_filter):
    rows = _run_tshark_multi_field_extract(
        pcap_file=pcap_file,
        fields=["frame.number"],
        display_filter=display_filter,
    )
    return len(rows)


def protocol_breakdown(pcap_file, total_packets):
    """Compute protocol-level packet distribution."""
    protocols = {
        "HTTP": count_packets_by_filter(pcap_file, "http.request"),
        "HTTPS": count_packets_by_filter(pcap_file, "tls.handshake || tcp.port == 443"),
        "DNS": count_packets_by_filter(pcap_file, "dns"),
        "TCP": count_packets_by_filter(pcap_file, "tcp"),
        "UDP": count_packets_by_filter(pcap_file, "udp"),
    }

    breakdown = []
    for name, count in protocols.items():
        pct = (count * 100.0 / total_packets) if total_packets > 0 else 0.0
        breakdown.append({"protocol": name, "count": count, "percentage": round(pct, 2)})

    breakdown.sort(key=lambda item: item["count"], reverse=True)
    return breakdown


def extract_domains(pcap_file):
    """Extract domains from DNS queries and TLS SNI fields."""
    dns_domains = _run_tshark_field_extract(
        pcap_file=pcap_file,
        field_name="dns.qry.name",
        display_filter="dns.qry.name",
    )

    tls_sni_domains = _run_tshark_field_extract(
        pcap_file=pcap_file,
        field_name="tls.handshake.extensions_server_name",
        display_filter="tls.handshake.extensions_server_name",
    )

    combined = dns_domains + tls_sni_domains
    return dns_domains, tls_sni_domains, combined


def classify_domain(domain):
    """Classify domain into a simple application category."""
    category, _ = classify_and_group_domain(domain)
    return category


def detect_suspicious_domains(domain_counter):
    """Detect suspicious domains using simple heuristic rules."""
    suspicious = []

    for domain, count in domain_counter.items():
        reasons = []

        if len(domain) > 40:
            reasons.append("Very long domain name")

        labels = domain.split(".")
        if any(len(label) > 20 for label in labels):
            reasons.append("Unusually long subdomain label")

        # If a label has many digits or random-looking alphanumeric blocks, flag it.
        if any(pattern.search(domain) for pattern in SUSPICIOUS_DOMAIN_REGEX):
            reasons.append("Unusual/random pattern in domain")

        if reasons:
            suspicious.append(
                {
                    "domain": domain,
                    "count": count,
                    "reason": "; ".join(sorted(set(reasons))),
                }
            )

    suspicious.sort(key=lambda x: x["count"], reverse=True)
    return suspicious


def generate_bar_chart(top_domains, output_image_path):
    """Create and save a bar chart for top domains."""
    os.makedirs(os.path.dirname(output_image_path), exist_ok=True)

    plt.figure(figsize=(10, 5))

    if not top_domains:
        plt.text(0.5, 0.5, "No traffic data captured", ha="center", va="center", fontsize=14)
        plt.axis("off")
    else:
        domains = [item[0] for item in top_domains]
        counts = [item[1] for item in top_domains]

        plt.bar(domains, counts)
        plt.title("Top 5 Domains by Requests")
        plt.xlabel("Domain")
        plt.ylabel("Request Count")
        plt.xticks(rotation=20, ha="right")
        plt.tight_layout()

    plt.savefig(output_image_path, dpi=140)
    plt.close()


def generate_pie_chart(category_breakdown, output_image_path):
    """Create and save a pie chart for category usage."""
    os.makedirs(os.path.dirname(output_image_path), exist_ok=True)
    plt.figure(figsize=(7, 7))

    if not category_breakdown:
        plt.text(0.5, 0.5, "No category data", ha="center", va="center", fontsize=14)
        plt.axis("off")
    else:
        labels = [item[0] for item in category_breakdown]
        sizes = [item[1] for item in category_breakdown]
        plt.pie(sizes, labels=labels, autopct="%1.1f%%", startangle=120)
        plt.title("Traffic Share by Category")
        plt.tight_layout()

    plt.savefig(output_image_path, dpi=140)
    plt.close()


def analyze_domains(domains):
    """Analyze domain list and return metrics, categories, and alerts."""
    domain_counter = Counter(domains)
    top_domains = domain_counter.most_common(10)

    category_counter = Counter()
    for domain, count in domain_counter.items():
        category_counter[classify_domain(domain)] += count

    category_breakdown = sorted(category_counter.items(), key=lambda x: x[1], reverse=True)

    high_traffic_alerts = [
        {"domain": domain, "count": count, "reason": "High traffic domain (>20 requests)"}
        for domain, count in domain_counter.items()
        if count > 20
    ]

    suspicious_alerts = detect_suspicious_domains(domain_counter)

    return {
        "domain_counter": domain_counter,
        "top_domains": top_domains,
        "category_breakdown": category_breakdown,
        "high_traffic_alerts": high_traffic_alerts,
        "suspicious_alerts": suspicious_alerts,
        "total_unique_domains": len(domain_counter),
        "total_domain_hits": sum(domain_counter.values()),
    }


def build_device_tracking(records):
    """Build device-wise domain usage summary."""
    device_app_counter = Counter()
    per_device_category = {}

    for record in records:
        key = (record["src_ip"], record["group_key"], record["category"])
        device_app_counter[key] += 1
        per_device_category.setdefault(record["src_ip"], Counter())
        per_device_category[record["src_ip"]][record["category"]] += 1

    tracking = []
    for (src_ip, app_or_domain, category), count in device_app_counter.most_common(20):
        category_counter = per_device_category.get(src_ip, Counter())
        dominant_category = category_counter.most_common(1)[0][0] if category_counter else "N/A"
        behavior = infer_usage_behavior(sorted(category_counter.items(), key=lambda x: x[1], reverse=True))
        tracking.append(
            {
                "src_ip": src_ip,
                "app_or_domain": app_or_domain,
                "category": category,
                "count": count,
                "device_behavior": behavior,
                "dominant_category": dominant_category,
            }
        )

    return tracking


def detect_intrusion_alerts(records, grouped_counter, raw_domain_counter, pcap_file):
    """Detect additional suspicious behavior signals."""
    alerts = []

    # 1) Too many domain requests from one source IP.
    per_ip_requests = Counter(record["src_ip"] for record in records)
    for src_ip, count in per_ip_requests.items():
        if count > 50:
            alerts.append(
                {
                    "type": "High Requests from IP",
                    "message": f"Possible abuse from {src_ip}: {count} domain requests observed.",
                }
            )

    # 2) Repeated unknown domains.
    unknown_hits = 0
    unknown_unique = 0
    for domain, count in raw_domain_counter.items():
        category, _ = classify_and_group_domain(domain)
        if category == "Other":
            unknown_unique += 1
            unknown_hits += count

    if unknown_unique >= 10 and unknown_hits >= 20:
        alerts.append(
            {
                "type": "Repeated Unknown Domains",
                "message": f"{unknown_unique} unknown domains with {unknown_hits} total hits detected.",
            }
        )

    # 3) Basic port scanning heuristic: one source touching many destination ports.
    port_rows = _run_tshark_multi_field_extract(
        pcap_file=pcap_file,
        fields=["ip.src", "tcp.dstport", "udp.dstport"],
        display_filter="ip.src && (tcp.dstport || udp.dstport)",
    )
    ip_ports = {}
    for row in port_rows:
        padded = row + [""] * (3 - len(row))
        src_ip, tcp_port, udp_port = padded[0], padded[1], padded[2]
        if not src_ip:
            continue
        port = tcp_port or udp_port
        if not port:
            continue
        ip_ports.setdefault(src_ip, set()).add(port)

    for src_ip, ports in ip_ports.items():
        if len(ports) > 30:
            alerts.append(
                {
                    "type": "Possible Port Scan",
                    "message": f"Possible scan detected from {src_ip}: {len(ports)} destination ports targeted.",
                }
            )

    # 4) Keep high-traffic grouped domains as additional security context.
    for group_key, count in grouped_counter.items():
        if count > 20:
            alerts.append(
                {
                    "type": "High Traffic Domain",
                    "message": f"{group_key} exceeded threshold with {count} requests.",
                }
            )

    return alerts


def infer_usage_behavior(category_breakdown):
    if not category_breakdown:
        return "No clear user behavior detected."

    total_hits = sum(count for _, count in category_breakdown)
    other_hits = next((count for category, count in category_breakdown if category == "Other"), 0)

    # For behavior inference, prefer recognized app categories over uncategorized traffic.
    known_categories = [(category, count) for category, count in category_breakdown if category != "Other"]
    if known_categories:
        top_category, top_count = known_categories[0]
    else:
        return (
            f"Traffic is mostly uncategorized/background domains ({other_hits} hits). "
            "Add more domain rules for better app-level attribution."
        )

    other_share = (other_hits / total_hits) if total_hits else 0

    if top_category == "Streaming":
        behavior = f"User is likely watching video or audio streams ({top_count} hits)."
    elif top_category in {"Browsing", "Cloud/Work"}:
        behavior = f"User is likely browsing or doing productivity work ({top_count} hits)."
    elif top_category in {"Messaging", "Social Media"}:
        behavior = f"User is likely active on social or messaging apps ({top_count} hits)."
    elif top_category == "Shopping":
        behavior = f"User is likely shopping or browsing products ({top_count} hits)."
    elif top_category == "System/Infra":
        behavior = f"Most observed traffic is infrastructure/background service traffic ({top_count} hits)."
    else:
        behavior = f"User activity appears mixed, dominated by {top_category} ({top_count} hits)."

    if other_share >= 0.5:
        return (
            f"{behavior} Note: uncategorized/background domains are also high "
            f"({other_hits} hits, {round(other_share * 100, 1)}%)."
        )

    return behavior


def compute_threat_score(intrusion_alerts, suspicious_alerts, category_breakdown):
    """Compute weighted threat score and return label + reasons."""
    score = 0
    reasons = []

    has_port_scan = any("port scan" in alert.get("type", "").lower() for alert in intrusion_alerts)
    if has_port_scan:
        score += 40
        reasons.append("Port-scan-like behavior detected (+40)")

    suspicious_count = len(suspicious_alerts)
    if suspicious_count > 10:
        score += 30
        reasons.append("High suspicious-domain count (>10) (+30)")
    elif suspicious_count > 0:
        score += 10
        reasons.append("Some suspicious domains detected (+10)")

    total_hits = sum(count for _, count in category_breakdown)
    other_hits = next((count for category, count in category_breakdown if category == "Other"), 0)
    unknown_ratio = (other_hits * 100.0 / total_hits) if total_hits > 0 else 0
    if unknown_ratio > 50:
        score += 20
        reasons.append("Unknown/Other traffic ratio > 50% (+20)")

    high_traffic_alert_count = sum(
        1 for alert in intrusion_alerts if "high traffic domain" in alert.get("type", "").lower()
    )
    if high_traffic_alert_count >= 3:
        score += 10
        reasons.append("Multiple high-traffic domain alerts (+10)")

    score = min(score, 100)
    if score <= 30:
        level = "Safe"
        color = "green"
    elif score <= 70:
        level = "Moderate"
        color = "yellow"
    else:
        level = "Risky"
        color = "red"

    return {
        "score": score,
        "level": level,
        "color": color,
        "unknown_ratio": round(unknown_ratio, 2),
        "reasons": reasons,
    }


def analyze_pcap(pcap_file, bar_chart_path=None, pie_chart_path=None, generate_charts=True):
    """Full pcap analysis used by both live snapshots and final stop analysis."""
    records = extract_domain_records(pcap_file)

    grouped_counter = Counter(record["group_key"] for record in records)
    raw_domain_counter = Counter(record["domain"] for record in records)

    # Frequency signal: repeatedly seen unknown domains are likely background infra traffic.
    for record in records:
        if record["category"] == "Other" and raw_domain_counter[record["domain"]] >= 20:
            record["category"] = "System/Infra"
            record["group_key"] = "High-Frequency Background Service"

    grouped_counter = Counter(record["group_key"] for record in records)
    raw_domain_counter = Counter(record["domain"] for record in records)
    top_domains = grouped_counter.most_common(10)

    category_counter = Counter()
    for record in records:
        category_counter[record["category"]] += 1
    category_breakdown = sorted(category_counter.items(), key=lambda x: x[1], reverse=True)

    suspicious_alerts = detect_suspicious_domains(raw_domain_counter)
    intrusion_alerts = detect_intrusion_alerts(records, grouped_counter, raw_domain_counter, pcap_file)
    device_tracking = build_device_tracking(records)
    top_apps = grouped_counter.most_common(10)

    total_packets = count_total_packets(pcap_file)
    protocol_stats = protocol_breakdown(pcap_file, total_packets)
    most_used_category = category_breakdown[0][0] if category_breakdown else "N/A"
    threat_score = compute_threat_score(intrusion_alerts, suspicious_alerts, category_breakdown)

    if generate_charts:
        if bar_chart_path:
            generate_bar_chart(top_domains=top_domains[:5], output_image_path=bar_chart_path)
        if pie_chart_path:
            generate_pie_chart(category_breakdown=category_breakdown, output_image_path=pie_chart_path)

    return {
        "top_domains": top_domains,
        "category_breakdown": category_breakdown,
        "suspicious_alerts": suspicious_alerts,
        "intrusion_alerts": intrusion_alerts,
        "device_tracking": device_tracking,
        "protocol_stats": protocol_stats,
        "top_apps": top_apps,
        "total_packets": total_packets,
        "total_unique_domains": len(grouped_counter),
        "total_domain_hits": sum(grouped_counter.values()),
        "most_used_category": most_used_category,
        "usage_behavior": infer_usage_behavior(category_breakdown),
        "threat_score": threat_score,
    }


def run_capture_and_analysis(interface_name, duration_seconds, pcap_file, chart_image_path):
    """Run full capture -> extract -> analyze pipeline."""
    started_at = datetime.now()

    capture_packets(interface_name=interface_name, duration_seconds=duration_seconds, pcap_file=pcap_file)
    dns_domains, tls_domains, combined_domains = extract_domains(pcap_file=pcap_file)
    analysis = analyze_pcap(
        pcap_file=pcap_file,
        bar_chart_path=chart_image_path,
        pie_chart_path=None,
        generate_charts=True,
    )

    completed_at = datetime.now()

    return {
        "started_at": started_at.strftime("%Y-%m-%d %H:%M:%S"),
        "completed_at": completed_at.strftime("%Y-%m-%d %H:%M:%S"),
        "capture_duration_seconds": duration_seconds,
        "interface": interface_name,
        "pcap_file": pcap_file,
        "dns_count": len(dns_domains),
        "tls_sni_count": len(tls_domains),
        "combined_count": len(combined_domains),
        "analysis": {
            **analysis,
        },
    }


def analyze_existing_capture(interface_name, pcap_file, chart_image_path, pie_chart_path=None, generate_charts=True):
    """Analyze an already captured pcap file and generate dashboard outputs."""
    started_at = datetime.now()

    if not os.path.exists(pcap_file):
        raise FileNotFoundError("Capture file not found. Start and stop a capture first.")

    # Retry briefly in case file-close buffers are still flushing after capture stop.
    last_error = None
    for _ in range(3):
        try:
            dns_domains, tls_domains, combined_domains = extract_domains(pcap_file=pcap_file)
            break
        except RuntimeError as error:
            last_error = error
            if _is_recoverable_capture_read_error(str(error)):
                time.sleep(0.5)
                continue
            raise
    else:
        if last_error:
            raise last_error
        dns_domains, tls_domains, combined_domains = [], [], []
    analysis = analyze_pcap(
        pcap_file=pcap_file,
        bar_chart_path=chart_image_path,
        pie_chart_path=pie_chart_path,
        generate_charts=generate_charts,
    )

    completed_at = datetime.now()

    return {
        "started_at": started_at.strftime("%Y-%m-%d %H:%M:%S"),
        "completed_at": completed_at.strftime("%Y-%m-%d %H:%M:%S"),
        "capture_duration_seconds": None,
        "interface": interface_name,
        "pcap_file": pcap_file,
        "dns_count": len(dns_domains),
        "tls_sni_count": len(tls_domains),
        "combined_count": len(combined_domains),
        "analysis": {
            **analysis,
        },
    }
