import os
from io import StringIO
import csv
import json
import importlib
import tempfile
from datetime import datetime

from flask import Flask, jsonify, make_response, redirect, render_template, request, url_for

from analyzer import (
    analyze_existing_capture,
    list_capture_interfaces,
    start_capture_process,
    stop_capture_process,
)


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CAPTURE_DIR = os.path.join(BASE_DIR, "captures")
STATIC_DIR = os.path.join(BASE_DIR, "static")
PCAP_FILE = os.path.join(CAPTURE_DIR, "latest_capture.pcap")
GRAPH_FILE = os.path.join(STATIC_DIR, "graph.png")
PIE_FILE = os.path.join(STATIC_DIR, "category_pie.png")
HISTORY_FILE = os.path.join(CAPTURE_DIR, "history.json")

INTERFACE_NAME = "Wi-Fi"

app = Flask(__name__)

capture_process = None
capture_started_at = None
capture_max_duration = 0
selected_interface = INTERFACE_NAME
last_live_snapshot = {"time": None, "total_packets": 0, "total_domain_hits": 0}

# Keep latest dashboard data in memory for this mini project.
latest_result = {
    "status": "idle",
    "message": "No capture has been run yet.",
    "timestamp": None,
    "data": None,
}


def ensure_directories():
    os.makedirs(CAPTURE_DIR, exist_ok=True)
    os.makedirs(STATIC_DIR, exist_ok=True)


def load_history():
    if not os.path.exists(HISTORY_FILE):
        return []
    try:
        with open(HISTORY_FILE, "r", encoding="utf-8") as file:
            return json.load(file)
    except Exception:
        return []


def save_history(entries):
    with open(HISTORY_FILE, "w", encoding="utf-8") as file:
        json.dump(entries, file, indent=2)


def append_history(result_payload):
    entries = load_history()
    analysis = result_payload.get("analysis", {})
    entries.insert(
        0,
        {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "total_packets": analysis.get("total_packets", 0),
            "total_domain_hits": analysis.get("total_domain_hits", 0),
            "total_unique_domains": analysis.get("total_unique_domains", 0),
            "most_used_category": analysis.get("most_used_category", "N/A"),
        },
    )
    save_history(entries[:15])


def is_capture_running():
    return capture_process is not None and capture_process.poll() is None


@app.route("/")
def index():
    history_entries = load_history()
    interfaces = list_capture_interfaces()
    return render_template(
        "index.html",
        result=latest_result,
        is_running=is_capture_running(),
        pcap_exists=os.path.exists(PCAP_FILE),
        capture_started_at=capture_started_at,
        capture_max_duration=capture_max_duration,
        interfaces=interfaces,
        selected_interface=selected_interface,
        history_entries=history_entries,
        now=datetime.now().strftime("%H:%M:%S"),
    )


@app.route("/start-capture", methods=["POST"])
def start_capture():
    global latest_result, capture_process, capture_started_at, capture_max_duration, selected_interface

    ensure_directories()

    try:
        if is_capture_running():
            latest_result = {
                "status": "running",
                "message": "Capture is already running. Click Stop Capture to analyze.",
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "data": latest_result.get("data"),
            }
            return redirect(url_for("index"))

        latest_result = {
            "status": "running",
            "message": "Capture started. Generate traffic, then click Stop Capture.",
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "data": latest_result.get("data"),
        }

        # Remove stale capture file so a previous interrupted run cannot poison analysis.
        if os.path.exists(PCAP_FILE):
            try:
                os.remove(PCAP_FILE)
            except OSError:
                # If the file is temporarily locked, tshark will still overwrite on success.
                pass

        duration_value = (request.form.get("capture_duration") or "0").strip()
        capture_max_duration = int(duration_value) if duration_value.isdigit() else 0
        selected_interface = (request.form.get("interface_name") or selected_interface or INTERFACE_NAME).strip()

        capture_process = start_capture_process(
            interface_name=selected_interface,
            pcap_file=PCAP_FILE,
            max_duration_seconds=capture_max_duration,
        )
        capture_started_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    except FileNotFoundError as error:
        latest_result = {
            "status": "error",
            "message": str(error),
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "data": None,
        }

    except RuntimeError as error:
        latest_result = {
            "status": "error",
            "message": str(error),
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "data": None,
        }

    except Exception as error:  # Safety fallback for unexpected issues.
        latest_result = {
            "status": "error",
            "message": f"Unexpected error: {error}",
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "data": None,
        }

    return redirect(url_for("index"))


@app.route("/stop-capture", methods=["POST"])
def stop_capture():
    global latest_result, capture_process, capture_started_at

    ensure_directories()

    try:
        running_now = is_capture_running()
        if not running_now and not os.path.exists(PCAP_FILE):
            latest_result = {
                "status": "error",
                "message": "No active capture found. Click Start Capture first.",
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "data": latest_result.get("data"),
            }
            return redirect(url_for("index"))

        if running_now:
            stop_capture_process(capture_process)
            capture_process = None

        analysis_output = analyze_existing_capture(
            interface_name=selected_interface,
            pcap_file=PCAP_FILE,
            chart_image_path=GRAPH_FILE,
            pie_chart_path=PIE_FILE,
        )

        latest_result = {
            "status": "success",
            "message": "Capture stopped and analysis completed successfully.",
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "data": analysis_output,
            "graph_version": int(datetime.now().timestamp()),
            "pie_version": int(datetime.now().timestamp()),
        }
        append_history(analysis_output)
        capture_started_at = None

    except FileNotFoundError as error:
        latest_result = {
            "status": "error",
            "message": str(error),
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "data": latest_result.get("data"),
        }

    except RuntimeError as error:
        latest_result = {
            "status": "error",
            "message": str(error),
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "data": latest_result.get("data"),
        }

    except Exception as error:
        latest_result = {
            "status": "error",
            "message": f"Unexpected error: {error}",
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "data": latest_result.get("data"),
        }

    finally:
        capture_process = None

    return redirect(url_for("index"))


@app.route("/clear-results", methods=["POST"])
def clear_results():
    global latest_result
    latest_result = {
        "status": "idle",
        "message": "Results cleared.",
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "data": None,
    }
    return redirect(url_for("index"))


@app.route("/download-report")
def download_report():
    if not latest_result.get("data"):
        return redirect(url_for("index"))

    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(["Group", "Category", "Count"])

    analysis = latest_result["data"].get("analysis", {})
    domain_to_category = {}
    for item in analysis.get("device_tracking", []):
        key = item["app_or_domain"]
        if key not in domain_to_category:
            domain_to_category[key] = item["category"]

    for group, count in analysis.get("top_domains", []):
        writer.writerow([group, domain_to_category.get(group, "Other"), count])

    csv_content = output.getvalue()
    output.close()

    response = make_response(csv_content)
    response.headers["Content-Type"] = "text/csv"
    response.headers["Content-Disposition"] = "attachment; filename=traffic_report.csv"
    return response


@app.route("/download-report-pdf")
def download_report_pdf():
    if not latest_result.get("data"):
        return redirect(url_for("index"))

    try:
        colors = importlib.import_module("reportlab.lib.colors")
        letter = importlib.import_module("reportlab.lib.pagesizes").letter
        get_sample_styles = importlib.import_module("reportlab.lib.styles").getSampleStyleSheet
        platypus = importlib.import_module("reportlab.platypus")
        Image = platypus.Image
        Paragraph = platypus.Paragraph
        SimpleDocTemplate = platypus.SimpleDocTemplate
        Spacer = platypus.Spacer
        Table = platypus.Table
        TableStyle = platypus.TableStyle
    except Exception:
        latest_result["status"] = "error"
        latest_result["message"] = "PDF export requires reportlab. Install it with pip install reportlab."
        latest_result["timestamp"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        return redirect(url_for("index"))

    analysis = latest_result["data"].get("analysis", {})
    fd, temp_pdf = tempfile.mkstemp(prefix="traffic_report_", suffix=".pdf")
    os.close(fd)

    try:
        doc = SimpleDocTemplate(temp_pdf, pagesize=letter)
        styles = get_sample_styles()
        story = []

        story.append(Paragraph("Smart Network Traffic Analyzer - Report", styles["Title"]))
        story.append(Spacer(1, 8))
        story.append(Paragraph(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", styles["Normal"]))
        story.append(Paragraph(f"Interface: {selected_interface}", styles["Normal"]))
        story.append(Spacer(1, 12))

        summary_rows = [
            ["Metric", "Value"],
            ["Total Packets", str(analysis.get("total_packets", 0))],
            ["Domain Hits", str(analysis.get("total_domain_hits", 0))],
            ["Unique Domains", str(analysis.get("total_unique_domains", 0))],
            ["Top Category", str(analysis.get("most_used_category", "N/A"))],
            ["Usage Behavior", str(analysis.get("usage_behavior", "N/A"))],
        ]

        threat = analysis.get("threat_score", {})
        summary_rows.append(["Threat Score", f"{threat.get('score', 0)} ({threat.get('level', 'N/A')})"])

        summary_table = Table(summary_rows, colWidths=[180, 340])
        summary_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        story.append(summary_table)
        story.append(Spacer(1, 12))

        for chart_path in [GRAPH_FILE, PIE_FILE]:
            if os.path.exists(chart_path):
                story.append(Image(chart_path, width=450, height=220))
                story.append(Spacer(1, 8))

        top_domains = analysis.get("top_domains", [])[:10]
        if top_domains:
            rows = [["Top Domain/App", "Count"]] + [[name, str(count)] for name, count in top_domains]
            domains_table = Table(rows, colWidths=[360, 160])
            domains_table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ]
                )
            )
            story.append(domains_table)

        doc.build(story)
        with open(temp_pdf, "rb") as file:
            pdf_bytes = file.read()

        response = make_response(pdf_bytes)
        response.headers["Content-Type"] = "application/pdf"
        response.headers["Content-Disposition"] = "attachment; filename=traffic_report.pdf"
        return response
    finally:
        try:
            if os.path.exists(temp_pdf):
                os.remove(temp_pdf)
        except OSError:
            pass


@app.route("/api/live")
def live_snapshot():
    global last_live_snapshot

    if not is_capture_running() or not os.path.exists(PCAP_FILE):
        last_live_snapshot = {"time": None, "total_packets": 0, "total_domain_hits": 0}
        return jsonify({"running": False, "message": "Capture not running."})

    try:
        live_data = analyze_existing_capture(
            interface_name=selected_interface,
            pcap_file=PCAP_FILE,
            chart_image_path=GRAPH_FILE,
            pie_chart_path=PIE_FILE,
            generate_charts=False,
        )
        analysis = live_data.get("analysis", {})
        now_dt = datetime.now()
        total_packets = analysis.get("total_packets", 0)
        total_hits = analysis.get("total_domain_hits", 0)

        packet_rate = 0.0
        domain_rate = 0.0
        if last_live_snapshot["time"] is not None:
            elapsed = (now_dt - last_live_snapshot["time"]).total_seconds()
            if elapsed > 0:
                packet_delta = max(0, total_packets - last_live_snapshot["total_packets"])
                hit_delta = max(0, total_hits - last_live_snapshot["total_domain_hits"])
                packet_rate = round(packet_delta / elapsed, 2)
                domain_rate = round(hit_delta / elapsed, 2)

        last_live_snapshot = {
            "time": now_dt,
            "total_packets": total_packets,
            "total_domain_hits": total_hits,
        }

        return jsonify(
            {
                "running": True,
                "top_domains": analysis.get("top_domains", [])[:5],
                "total_packets": total_packets,
                "total_domain_hits": total_hits,
                "most_used_category": analysis.get("most_used_category", "N/A"),
                "packet_rate": packet_rate,
                "domain_rate": domain_rate,
                "protocol_stats": analysis.get("protocol_stats", []),
                "top_apps": analysis.get("top_apps", [])[:5],
            }
        )
    except Exception as error:
        return jsonify({"running": True, "error": str(error)})


@app.route("/api/interfaces")
def list_interfaces_api():
    return jsonify({"interfaces": list_capture_interfaces(), "selected": selected_interface})


if __name__ == "__main__":
    ensure_directories()
    app.run(host="0.0.0.0", port=5000, debug=True)
