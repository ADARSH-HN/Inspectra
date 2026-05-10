function renderLiveDomains(domains) {
    const list = document.getElementById("live-domains");
    if (!list) {
        return;
    }

    list.innerHTML = "";

    if (!domains || domains.length === 0) {
        const li = document.createElement("li");
        li.textContent = "No live domain data yet.";
        list.appendChild(li);
        return;
    }

    domains.forEach(function (entry) {
        const li = document.createElement("li");
        const domain = entry[0];
        const count = entry[1];
        li.innerHTML = "<strong>" + domain + "</strong><span>(" + count + " requests)</span>";
        list.appendChild(li);
    });
}

function renderLiveApps(apps) {
    const list = document.getElementById("live-apps");
    if (!list) {
        return;
    }

    list.innerHTML = "";

    if (!apps || apps.length === 0) {
        const li = document.createElement("li");
        li.textContent = "No live app data yet.";
        list.appendChild(li);
        return;
    }

    apps.forEach(function (entry) {
        const li = document.createElement("li");
        const app = entry[0];
        const count = entry[1];
        li.innerHTML = "<strong>" + app + "</strong><span>(" + count + " hits)</span>";
        list.appendChild(li);
    });
}

function buildLineChart(canvasId, label, color) {
    const canvas = document.getElementById(canvasId);
    if (!canvas || typeof Chart === "undefined") {
        return null;
    }

    return new Chart(canvas.getContext("2d"), {
        type: "line",
        data: {
            labels: [],
            datasets: [
                {
                    label: label,
                    data: [],
                    borderColor: color,
                    backgroundColor: "rgba(0,0,0,0)",
                    borderWidth: 2,
                    pointRadius: 1.5,
                    tension: 0.25,
                },
            ],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            animation: false,
            scales: {
                y: { beginAtZero: true },
            },
            plugins: {
                legend: { labels: { color: "#d1d5db" } },
            },
        },
    });
}

function buildProtocolChart() {
    const canvas = document.getElementById("protocol-usage-chart");
    if (!canvas || typeof Chart === "undefined") {
        return null;
    }

    const protocolLabels = ["HTTP", "HTTPS", "DNS", "TCP", "UDP"];

    return new Chart(canvas.getContext("2d"), {
        type: "line",
        data: {
            labels: [],
            datasets: protocolLabels.map(function (name, idx) {
                const colors = ["#60a5fa", "#34d399", "#f59e0b", "#a78bfa", "#f87171"];
                return {
                    label: name,
                    data: [],
                    borderColor: colors[idx % colors.length],
                    backgroundColor: "rgba(0,0,0,0)",
                    borderWidth: 2,
                    pointRadius: 1,
                    tension: 0.2,
                };
            }),
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            animation: false,
            scales: {
                y: { beginAtZero: true },
            },
            plugins: {
                legend: { labels: { color: "#d1d5db" } },
            },
        },
    });
}

const packetRateChart = buildLineChart("packet-rate-chart", "Packets/s", "#38bdf8");
const domainRateChart = buildLineChart("domain-rate-chart", "Domains/s", "#2dd4bf");
const protocolChart = buildProtocolChart();

function renderTopAppsChart(topApps) {
    const canvas = document.getElementById("top-apps-chart");
    if (!canvas || typeof Chart === "undefined" || !topApps || topApps.length === 0) {
        return;
    }

    const labels = topApps.map(function (row) { return row[0]; });
    const values = topApps.map(function (row) { return row[1]; });

    new Chart(canvas.getContext("2d"), {
        type: "bar",
        data: {
            labels: labels,
            datasets: [
                {
                    label: "App Hits",
                    data: values,
                    backgroundColor: "rgba(45, 212, 191, 0.45)",
                    borderColor: "#2dd4bf",
                    borderWidth: 1.5,
                    categoryPercentage: 0.58,
                    barPercentage: 0.58,
                },
            ],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: false },
            },
            scales: {
                y: { beginAtZero: true },
            },
        },
    });
}

function trimChart(chart, maxPoints) {
    if (!chart) {
        return;
    }

    while (chart.data.labels.length > maxPoints) {
        chart.data.labels.shift();
        chart.data.datasets.forEach(function (dataset) {
            dataset.data.shift();
        });
    }
}

function addChartPoint(chart, label, values) {
    if (!chart) {
        return;
    }

    chart.data.labels.push(label);
    chart.data.datasets.forEach(function (dataset, index) {
        const value = Array.isArray(values) ? values[index] : values;
        dataset.data.push(value || 0);
    });
    trimChart(chart, 20);
    chart.update();
}

function updateLivePanel(data) {
    const liveStatus = document.getElementById("live-status");
    const packets = document.getElementById("live-packets");
    const hits = document.getElementById("live-hits");
    const category = document.getElementById("live-category");

    if (!liveStatus || !packets || !hits || !category) {
        return;
    }

    if (!data.running) {
        liveStatus.textContent = "Capture not running.";
        packets.textContent = "0";
        hits.textContent = "0";
        category.textContent = "N/A";
        renderLiveDomains([]);
        renderLiveApps([]);
        return;
    }

    if (data.error) {
        liveStatus.textContent = "Live update error: " + data.error;
        return;
    }

    liveStatus.textContent = "Live monitoring is active...";
    packets.textContent = String(data.total_packets || 0);
    hits.textContent = String(data.total_domain_hits || 0);
    category.textContent = data.most_used_category || "N/A";

    renderLiveDomains(data.top_domains || []);
    renderLiveApps(data.top_apps || []);

    const label = new Date().toLocaleTimeString();
    addChartPoint(packetRateChart, label, data.packet_rate || 0);
    addChartPoint(domainRateChart, label, data.domain_rate || 0);

    const protocolLookup = {};
    (data.protocol_stats || []).forEach(function (row) {
        protocolLookup[row.protocol] = row.count || 0;
    });
    addChartPoint(protocolChart, label, [
        protocolLookup.HTTP || 0,
        protocolLookup.HTTPS || 0,
        protocolLookup.DNS || 0,
        protocolLookup.TCP || 0,
        protocolLookup.UDP || 0,
    ]);
}

function pollLiveData() {
    if (!window.CAPTURE_RUNNING) {
        return;
    }

    fetch("/api/live")
        .then(function (response) {
            return response.json();
        })
        .then(function (data) {
            updateLivePanel(data);
        })
        .catch(function () {
            const liveStatus = document.getElementById("live-status");
            if (liveStatus) {
                liveStatus.textContent = "Live update failed.";
            }
        });
}

pollLiveData();
setInterval(pollLiveData, 5000);
renderTopAppsChart(window.TOP_APPS || []);
