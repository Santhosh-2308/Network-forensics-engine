import os
import json
import csv
import streamlit as st
from html import escape
from collections import Counter

st.set_page_config(
    page_title="Network Forensics Engine",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

OUTPUT_DIR = "data/outputs"
CASE_FILE = os.path.join(OUTPUT_DIR, "case_report.json")
FLOWS_FILE = os.path.join(OUTPUT_DIR, "flows.csv")
DNS_FILE = os.path.join(OUTPUT_DIR, "dns_artifacts.csv")
HTTP_FILE = os.path.join(OUTPUT_DIR, "http_artifacts.csv")
TLS_FILE = os.path.join(OUTPUT_DIR, "tls_artifacts.csv")
TIMELINE_FILE = os.path.join(OUTPUT_DIR, "timeline.csv")
HTML_REPORT_FILE = os.path.join(OUTPUT_DIR, "report.html")


def load_json(path: str):
    if not os.path.exists(path):
        return {}
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def load_csv(path: str):
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def to_int(value, default=0):
    try:
        return int(float(value))
    except Exception:
        return default


def filter_rows(rows: list, query: str):
    if not query:
        return rows
    q = query.lower()
    result = []
    for row in rows:
        joined = " ".join(str(v) for v in row.values()).lower()
        if q in joined:
            result.append(row)
    return result


def severity_badge_html(severity: str):
    sev = (severity or "low").lower()
    allowed = {"low", "medium", "high", "critical"}
    if sev not in allowed:
        sev = "low"
    return f'<span class="sev sev-{sev}">{escape(sev)}</span>'


def inject_css():
    st.markdown(
        """
        <style>
        :root {
            --bg: #08111f;
            --panel: rgba(15, 23, 42, 0.86);
            --panel-2: rgba(17, 24, 39, 0.95);
            --border: rgba(148, 163, 184, 0.18);
            --text: #e5eefb;
            --muted: #93a4bf;
            --blue: #60a5fa;
            --cyan: #22d3ee;
            --green: #34d399;
            --amber: #fbbf24;
            --orange: #fb923c;
            --red: #f87171;
            --shadow: 0 18px 45px rgba(0,0,0,0.25);
        }

        html, body, [data-testid="stAppViewContainer"], .main {
            background:
                radial-gradient(circle at top left, rgba(37, 99, 235, 0.18), transparent 28%),
                radial-gradient(circle at top right, rgba(34, 211, 238, 0.14), transparent 24%),
                linear-gradient(180deg, #06101d 0%, #08111f 100%);
            color: var(--text);
        }

        [data-testid="stHeader"] {
            background: rgba(0,0,0,0);
        }

        [data-testid="stSidebar"] {
            background: linear-gradient(180deg, #0b1322 0%, #0f172a 100%);
            border-right: 1px solid var(--border);
        }

        [data-testid="stSidebar"] * {
            color: var(--text) !important;
        }

        .block-container {
            max-width: 1450px;
            padding-top: 1.2rem;
            padding-bottom: 2rem;
        }

        .hero {
            position: relative;
            overflow: hidden;
            border-radius: 26px;
            padding: 30px 34px;
            background:
                linear-gradient(135deg, rgba(15,23,42,0.95), rgba(30,41,59,0.92) 40%, rgba(15,23,42,0.96));
            border: 1px solid var(--border);
            box-shadow: var(--shadow);
            margin-bottom: 22px;
        }

        .hero:before {
            content: "";
            position: absolute;
            inset: 0;
            background:
                radial-gradient(circle at 85% 20%, rgba(96,165,250,0.18), transparent 22%),
                radial-gradient(circle at 75% 80%, rgba(34,211,238,0.12), transparent 22%);
            pointer-events: none;
        }

        .hero-kicker {
            color: #8ec5ff;
            font-size: 12px;
            font-weight: 800;
            letter-spacing: 0.14em;
            text-transform: uppercase;
        }

        .hero-title {
            color: white;
            font-size: 38px;
            font-weight: 800;
            margin-top: 10px;
            line-height: 1.15;
        }

        .hero-subtitle {
            color: #c3d2e8;
            font-size: 15.5px;
            margin-top: 12px;
            max-width: 900px;
            line-height: 1.7;
        }

        .sidebar-brand {
            border-radius: 18px;
            padding: 16px 16px;
            margin-bottom: 18px;
            background: linear-gradient(135deg, rgba(30,64,175,0.28), rgba(8,145,178,0.18));
            border: 1px solid rgba(96,165,250,0.2);
        }

        .sidebar-brand-title {
            font-size: 18px;
            font-weight: 800;
            color: white;
        }

        .sidebar-brand-sub {
            color: #c7d6ea;
            font-size: 13px;
            margin-top: 6px;
            line-height: 1.55;
        }

        .metric-card {
            border-radius: 22px;
            padding: 20px 20px 18px 20px;
            background: linear-gradient(180deg, rgba(15,23,42,0.96), rgba(17,24,39,0.96));
            border: 1px solid var(--border);
            box-shadow: var(--shadow);
            min-height: 120px;
        }

        .metric-top {
            display: flex;
            justify-content: space-between;
            align-items: center;
        }

        .metric-label {
            color: var(--muted);
            font-size: 13px;
            font-weight: 600;
        }

        .metric-dot {
            width: 10px;
            height: 10px;
            border-radius: 999px;
            background: linear-gradient(135deg, var(--cyan), var(--blue));
            box-shadow: 0 0 18px rgba(34,211,238,0.4);
        }

        .metric-value {
            color: white;
            font-size: 34px;
            font-weight: 800;
            margin-top: 12px;
        }

        .metric-foot {
            color: #9cb0cb;
            font-size: 12px;
            margin-top: 10px;
        }

        .panel {
            border-radius: 22px;
            padding: 18px 18px;
            background: linear-gradient(180deg, rgba(15,23,42,0.95), rgba(17,24,39,0.95));
            border: 1px solid var(--border);
            box-shadow: var(--shadow);
            margin-bottom: 16px;
        }

        .panel-title {
            color: white;
            font-size: 20px;
            font-weight: 800;
            margin-bottom: 8px;
        }

        .panel-subtitle {
            color: var(--muted);
            font-size: 13px;
            margin-bottom: 14px;
            line-height: 1.6;
        }

        .alert-card {
            border-radius: 18px;
            padding: 15px 16px;
            margin-bottom: 12px;
            border: 1px solid rgba(148,163,184,0.16);
            background:
                linear-gradient(180deg, rgba(15,23,42,0.96), rgba(17,24,39,0.94));
        }

        .alert-head {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 8px;
            margin-bottom: 10px;
        }

        .alert-title {
            color: white;
            font-size: 15px;
            font-weight: 700;
        }

        .alert-row {
            color: #d8e3f3;
            font-size: 13px;
            margin-bottom: 4px;
            line-height: 1.5;
        }

        .alert-key {
            color: #8ec5ff;
            font-weight: 700;
        }

        .sev {
            display: inline-block;
            border-radius: 999px;
            padding: 4px 10px;
            font-size: 11px;
            font-weight: 800;
            letter-spacing: 0.06em;
            text-transform: uppercase;
        }

        .sev-low {
            background: rgba(16,185,129,0.12);
            border: 1px solid rgba(16,185,129,0.38);
            color: #86efac;
        }

        .sev-medium {
            background: rgba(251,191,36,0.12);
            border: 1px solid rgba(251,191,36,0.35);
            color: #fde68a;
        }

        .sev-high {
            background: rgba(249,115,22,0.12);
            border: 1px solid rgba(249,115,22,0.35);
            color: #fdba74;
        }

        .sev-critical {
            background: rgba(239,68,68,0.12);
            border: 1px solid rgba(239,68,68,0.35);
            color: #fca5a5;
        }

        .mini-stat {
            border-radius: 16px;
            padding: 14px 14px;
            background: rgba(2,8,23,0.32);
            border: 1px solid rgba(148,163,184,0.12);
            margin-bottom: 10px;
        }

        .mini-stat-label {
            color: var(--muted);
            font-size: 12px;
        }

        .mini-stat-value {
            color: white;
            font-size: 20px;
            font-weight: 800;
            margin-top: 5px;
        }

        .table-wrap {
            overflow-x: auto;
            border-radius: 18px;
            border: 1px solid var(--border);
            background: rgba(2,6,23,0.38);
        }

        table.nfe-table {
            width: 100%;
            border-collapse: collapse;
            font-size: 13px;
        }

        table.nfe-table th {
            text-align: left;
            padding: 12px 12px;
            color: #d9e7f8;
            background: rgba(15,23,42,0.96);
            border-bottom: 1px solid var(--border);
            position: sticky;
            top: 0;
        }

        table.nfe-table td {
            text-align: left;
            padding: 11px 12px;
            color: #deebfa;
            border-bottom: 1px solid rgba(148,163,184,0.09);
            vertical-align: top;
        }

        table.nfe-table tr:hover td {
            background: rgba(96,165,250,0.06);
        }

        .pill {
            display: inline-block;
            padding: 4px 10px;
            border-radius: 999px;
            font-size: 11px;
            color: #bfdbfe;
            border: 1px solid rgba(96,165,250,0.28);
            background: rgba(59,130,246,0.08);
        }

        .report-box {
            border-radius: 18px;
            padding: 18px;
            background: linear-gradient(180deg, rgba(15,23,42,0.95), rgba(17,24,39,0.95));
            border: 1px solid var(--border);
            box-shadow: var(--shadow);
            color: #dce7f5;
            line-height: 1.75;
        }

        .stTabs [data-baseweb="tab-list"] {
            gap: 10px;
        }

        .stTabs [data-baseweb="tab"] {
            background: rgba(15,23,42,0.8);
            border-radius: 12px;
            border: 1px solid var(--border);
            padding: 10px 16px;
        }

        .stTabs [aria-selected="true"] {
            background: linear-gradient(135deg, rgba(30,64,175,0.30), rgba(8,145,178,0.18));
            border: 1px solid rgba(96,165,250,0.35) !important;
        }

        .stDownloadButton button {
            width: 100%;
            border-radius: 14px;
            border: 1px solid rgba(96,165,250,0.25);
            background: linear-gradient(135deg, rgba(30,64,175,0.25), rgba(8,145,178,0.16));
            color: white;
            font-weight: 700;
        }

        .stTextInput input, .stSelectbox div[data-baseweb="select"] > div, .stNumberInput input {
            background: rgba(15,23,42,0.82) !important;
            color: white !important;
            border: 1px solid rgba(148,163,184,0.18) !important;
            border-radius: 12px !important;
        }

        hr {
            border-color: rgba(148,163,184,0.12);
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def render_hero():
    st.markdown(
        """
        <div class="hero">
            <div class="hero-kicker">Network Forensics • Threat Detection • Evidence Correlation</div>
            <div class="hero-title">Network Forensics Engine Dashboard</div>
            <div class="hero-subtitle">
                A professional investigation workspace for packet capture analysis, behavioral detections,
                evidence review, communication mapping, and case-driven reporting.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_metric(label: str, value, foot: str = ""):
    st.markdown(
        f"""
        <div class="metric-card">
            <div class="metric-top">
                <div class="metric-label">{escape(str(label))}</div>
                <div class="metric-dot"></div>
            </div>
            <div class="metric-value">{escape(str(value))}</div>
            <div class="metric-foot">{escape(foot)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_section(title: str, subtitle: str = ""):
    st.markdown(
        f"""
        <div class="panel">
            <div class="panel-title">{escape(title)}</div>
            <div class="panel-subtitle">{escape(subtitle)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_alerts(alerts: list, title: str):
    st.markdown(f"### {title}")
    if not alerts:
        st.markdown('<div class="panel-subtitle">No findings in this category.</div>', unsafe_allow_html=True)
        return

    for item in alerts:
        sev = "medium"
        text = str(item).lower()
        if "critical" in text:
            sev = "critical"
        elif "high" in text:
            sev = "high"

        rows = []
        for k, v in item.items():
            rows.append(
                f'<div class="alert-row"><span class="alert-key">{escape(str(k))}</span>: {escape(str(v))}</div>'
            )

        st.markdown(
            f"""
            <div class="alert-card">
                <div class="alert-head">
                    <div class="alert-title">{escape(title[:-1] if title.endswith("s") else title)}</div>
                    <div>{severity_badge_html(sev)}</div>
                </div>
                {''.join(rows)}
            </div>
            """,
            unsafe_allow_html=True,
        )


def render_score_table(rows: list, title: str, limit: int = 10):
    st.markdown(f"### {title}")
    if not rows:
        st.info("No records available.")
        return

    html = ['<div class="table-wrap"><table class="nfe-table">']
    html.append("<thead><tr><th>Entity</th><th>Score</th><th>Severity</th></tr></thead><tbody>")
    for row in rows[:limit]:
        html.append(
            "<tr>"
            f"<td>{escape(str(row.get('entity', '')))}</td>"
            f"<td>{escape(str(row.get('score', '')))}</td>"
            f"<td>{severity_badge_html(str(row.get('severity', 'low')))}</td>"
            "</tr>"
        )
    html.append("</tbody></table></div>")
    st.markdown("".join(html), unsafe_allow_html=True)


def render_table(rows: list, title: str, limit: int = 25):
    st.markdown(f"### {title}")
    if not rows:
        st.info("No rows available.")
        return

    rows = rows[:limit]
    headers = list(rows[0].keys())

    html = ['<div class="table-wrap"><table class="nfe-table">']
    html.append("<thead><tr>")
    for h in headers:
        html.append(f"<th>{escape(str(h))}</th>")
    html.append("</tr></thead><tbody>")

    for row in rows:
        html.append("<tr>")
        for h in headers:
            val = row.get(h, "")
            if len(str(val)) > 120:
                val = str(val)[:120] + "..."
            html.append(f"<td>{escape(str(val))}</td>")
        html.append("</tr>")

    html.append("</tbody></table></div>")
    st.markdown("".join(html), unsafe_allow_html=True)


def build_graphviz(flows: list, max_edges: int = 25):
    edge_counter = Counter()
    for row in flows:
        src = row.get("src_ip", "")
        dst = row.get("dst_ip", "")
        if src and dst:
            edge_counter[(src, dst)] += to_int(row.get("packet_count", 1), 1)

    top_edges = edge_counter.most_common(max_edges)

    lines = [
        "digraph G {",
        'rankdir="LR";',
        'bgcolor="transparent";',
        'graph [pad="0.4", nodesep="0.45", ranksep="0.9"];',
        'node [shape=box, style="rounded,filled", fillcolor="#0f172a", color="#60a5fa", fontcolor="#e5eefb", penwidth="1.2"];',
        'edge [color="#64748b", fontcolor="#cbd5e1"];'
    ]

    for (src, dst), weight in top_edges:
        src = src.replace('"', "")
        dst = dst.replace('"', "")
        lines.append(f'"{src}" -> "{dst}" [label="{weight}"];')

    lines.append("}")
    return "\n".join(lines)


inject_css()

if not os.path.exists(CASE_FILE):
    st.error("Run the backend first. `data/outputs/case_report.json` was not found.")
    st.stop()

case_data = load_json(CASE_FILE)
flows = load_csv(FLOWS_FILE)
dns_rows = load_csv(DNS_FILE)
http_rows = load_csv(HTTP_FILE)
tls_rows = load_csv(TLS_FILE)
timeline_rows = load_csv(TIMELINE_FILE)

summary = case_data.get("summary", {})
alerts = case_data.get("alerts", {})
scores = case_data.get("scores", {})
graph_summary = case_data.get("graph_summary", {})

st.sidebar.markdown(
    """
    <div class="sidebar-brand">
        <div class="sidebar-brand-title">🛡️ Network Forensics Engine</div>
        <div class="sidebar-brand-sub">
            Security investigation dashboard for traffic evidence, alerts, scoring, and case outputs.
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)

section = st.sidebar.radio(
    "Navigation",
    [
        "Executive Overview",
        "Alerts Center",
        "Investigation Explorer",
        "Communication Graph",
        "Evidence Tables",
        "Case Report",
    ],
)

search_term = st.sidebar.text_input("Search keyword / IP / domain")
row_limit = st.sidebar.slider("Rows to show", 10, 100, 25, 5)

filtered_flows = filter_rows(flows, search_term)
filtered_dns = filter_rows(dns_rows, search_term)
filtered_http = filter_rows(http_rows, search_term)
filtered_tls = filter_rows(tls_rows, search_term)
filtered_timeline = filter_rows(timeline_rows, search_term)

render_hero()

if section == "Executive Overview":
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_metric("Flows", summary.get("flow_count", 0), "Session-level communication records")
    with c2:
        render_metric("DNS Records", summary.get("dns_records", 0), "Extracted query activity")
    with c3:
        render_metric("HTTP Records", summary.get("http_records", 0), "Visible web protocol artifacts")
    with c4:
        render_metric("TLS Records", summary.get("tls_records", 0), "Encrypted session indicators")

    c5, c6, c7 = st.columns(3)
    with c5:
        render_metric("Beaconing Alerts", summary.get("beaconing_alerts", 0), "Periodic communication findings")
    with c6:
        render_metric("DNS Tunneling Alerts", summary.get("dns_tunneling_alerts", 0), "Suspicious DNS behavior")
    with c7:
        render_metric("Port Scan Alerts", summary.get("port_scan_alerts", 0), "Scan-like targeting patterns")

    left, right = st.columns([1.15, 1])

    with left:
        st.markdown('<div class="panel-title">Case Snapshot</div>', unsafe_allow_html=True)
        st.markdown(
            f"""
            <div class="panel">
                <div class="mini-stat">
                    <div class="mini-stat-label">Graph Nodes</div>
                    <div class="mini-stat-value">{escape(str(graph_summary.get("node_count", 0)))}</div>
                </div>
                <div class="mini-stat">
                    <div class="mini-stat-label">Graph Edges</div>
                    <div class="mini-stat-value">{escape(str(graph_summary.get("edge_count", 0)))}</div>
                </div>
                <div class="mini-stat">
                    <div class="mini-stat-label">Search Scope</div>
                    <div class="mini-stat-value">{escape(search_term or "Full Case")}</div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        render_table(filtered_timeline, "Recent Timeline Events", limit=12)

    with right:
        render_score_table(scores.get("hosts", []), "Top Host Risk Scores", limit=10)
        st.markdown("<div style='height:14px'></div>", unsafe_allow_html=True)
        render_score_table(scores.get("domains", []), "Top Domain Risk Scores", limit=10)

elif section == "Alerts Center":
    left, right = st.columns(2)
    with left:
        render_alerts(alerts.get("beaconing", []), "Beaconing Alerts")
        render_alerts(alerts.get("dns_tunneling", []), "DNS Tunneling Alerts")
    with right:
        render_alerts(alerts.get("port_scanning", []), "Port Scanning Alerts")

elif section == "Investigation Explorer":
    mode = st.selectbox("Explore by", ["Host", "Domain", "Timeline", "Flows"])

    if mode == "Host":
        host_options = [row.get("entity", "") for row in scores.get("hosts", [])]
        selected_host = st.selectbox("Select host", [""] + host_options)
        if selected_host:
            related_flows = [
                row for row in flows
                if row.get("src_ip") == selected_host or row.get("dst_ip") == selected_host
            ]
            related_timeline = [
                row for row in timeline_rows
                if row.get("source") == selected_host or row.get("destination") == selected_host
            ]
            related_dns = [
                row for row in dns_rows
                if row.get("src_ip") == selected_host or row.get("dst_ip") == selected_host
            ]

            st.markdown(f"<div class='pill'>Investigating host: {escape(selected_host)}</div>", unsafe_allow_html=True)
            st.markdown("<div style='height:12px'></div>", unsafe_allow_html=True)

            t1, t2, t3 = st.tabs(["Flows", "Timeline", "DNS"])
            with t1:
                render_table(related_flows, f"Flows related to {selected_host}", limit=row_limit)
            with t2:
                render_table(related_timeline, f"Timeline related to {selected_host}", limit=row_limit)
            with t3:
                render_table(related_dns, f"DNS related to {selected_host}", limit=row_limit)
        else:
            st.info("Select a host to inspect related evidence.")

    elif mode == "Domain":
        domain_options = [row.get("entity", "") for row in scores.get("domains", [])]
        selected_domain = st.selectbox("Select domain", [""] + domain_options)
        if selected_domain:
            related_dns = [
                row for row in dns_rows
                if selected_domain in row.get("query", "") or selected_domain in str(row.get("answers", ""))
            ]
            st.markdown(f"<div class='pill'>Investigating domain: {escape(selected_domain)}</div>", unsafe_allow_html=True)
            st.markdown("<div style='height:12px'></div>", unsafe_allow_html=True)
            render_table(related_dns, f"DNS evidence for {selected_domain}", limit=row_limit)
        else:
            st.info("Select a domain to inspect related evidence.")

    elif mode == "Timeline":
        render_table(filtered_timeline, "Filtered Timeline", limit=row_limit)

    elif mode == "Flows":
        render_table(filtered_flows, "Filtered Flows", limit=row_limit)

elif section == "Communication Graph":
    st.markdown(
        """
        <div class="panel">
            <div class="panel-title">Communication Map</div>
            <div class="panel-subtitle">
                Visual overview of the strongest observed source-to-destination relationships
                from flow evidence. Use filters in the sidebar to narrow the displayed graph.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.graphviz_chart(build_graphviz(filtered_flows if filtered_flows else flows, max_edges=25))

    top_nodes = graph_summary.get("top_degree_nodes", [])
    node_rows = [{"node": n[0], "degree": n[1]} for n in top_nodes]
    render_table(node_rows, "Top Communication Nodes", limit=10)

elif section == "Evidence Tables":
    t1, t2, t3, t4, t5 = st.tabs(["Flows", "DNS", "HTTP", "TLS", "Timeline"])
    with t1:
        render_table(filtered_flows, "Flow Evidence", limit=row_limit)
    with t2:
        render_table(filtered_dns, "DNS Evidence", limit=row_limit)
    with t3:
        render_table(filtered_http, "HTTP Evidence", limit=row_limit)
    with t4:
        render_table(filtered_tls, "TLS Evidence", limit=row_limit)
    with t5:
        render_table(filtered_timeline, "Timeline Evidence", limit=row_limit)

elif section == "Case Report":
    st.markdown(
        """
        <div class="panel">
            <div class="panel-title">Investigator Report</div>
            <div class="panel-subtitle">
                Downloadable outputs for project demos, academic evaluation, or analyst review.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    report_text = f"""
Case Summary
- Total flows observed: {summary.get('flow_count', 0)}
- DNS records extracted: {summary.get('dns_records', 0)}
- HTTP records extracted: {summary.get('http_records', 0)}
- TLS records extracted: {summary.get('tls_records', 0)}
- Beaconing alerts: {summary.get('beaconing_alerts', 0)}
- DNS tunneling alerts: {summary.get('dns_tunneling_alerts', 0)}
- Port scan alerts: {summary.get('port_scan_alerts', 0)}

Top Host Scores
{json.dumps(scores.get('hosts', [])[:10], indent=2)}

Top Domain Scores
{json.dumps(scores.get('domains', [])[:10], indent=2)}
""".strip()

    c1, c2, c3 = st.columns(3)

    with c1:
        st.download_button(
            "Download Case Report JSON",
            data=json.dumps(case_data, indent=2),
            file_name="case_report.json",
            mime="application/json",
        )

    with c2:
        if os.path.exists(HTML_REPORT_FILE):
            with open(HTML_REPORT_FILE, "r", encoding="utf-8") as f:
                html_data = f.read()
            st.download_button(
                "Download HTML Report",
                data=html_data,
                file_name="report.html",
                mime="text/html",
            )

    with c3:
        st.download_button(
            "Download Executive Summary TXT",
            data=report_text,
            file_name="executive_summary.txt",
            mime="text/plain",
        )

    st.markdown("<div style='height:12px'></div>", unsafe_allow_html=True)
    st.markdown(f"<div class='report-box'>{escape(report_text).replace(chr(10), '<br>')}</div>", unsafe_allow_html=True)