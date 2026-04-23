from jinja2 import Template


HTML_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>Network Forensics Report</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 24px; }
        h1, h2 { color: #222; }
        table { border-collapse: collapse; width: 100%; margin-bottom: 24px; }
        th, td { border: 1px solid #ccc; padding: 8px; font-size: 14px; }
        th { background: #f3f3f3; }
        .card { padding: 12px; border: 1px solid #ddd; margin-bottom: 16px; }
    </style>
</head>
<body>
    <h1>Network Forensics Report</h1>

    <div class="card">
        <h2>Summary</h2>
        <ul>
            <li>Flows: {{ case_data.summary.flow_count }}</li>
            <li>DNS records: {{ case_data.summary.dns_records }}</li>
            <li>HTTP records: {{ case_data.summary.http_records }}</li>
            <li>TLS records: {{ case_data.summary.tls_records }}</li>
            <li>Beaconing alerts: {{ case_data.summary.beaconing_alerts }}</li>
            <li>DNS tunneling alerts: {{ case_data.summary.dns_tunneling_alerts }}</li>
            <li>Port scan alerts: {{ case_data.summary.port_scan_alerts }}</li>
        </ul>
    </div>

    <div class="card">
        <h2>Top Host Scores</h2>
        <table>
            <tr><th>Host</th><th>Score</th><th>Severity</th></tr>
            {% for row in case_data.scores.hosts %}
            <tr>
                <td>{{ row.entity }}</td>
                <td>{{ row.score }}</td>
                <td>{{ row.severity }}</td>
            </tr>
            {% endfor %}
        </table>
    </div>

    <div class="card">
        <h2>Top Domain Scores</h2>
        <table>
            <tr><th>Domain</th><th>Score</th><th>Severity</th></tr>
            {% for row in case_data.scores.domains %}
            <tr>
                <td>{{ row.entity }}</td>
                <td>{{ row.score }}</td>
                <td>{{ row.severity }}</td>
            </tr>
            {% endfor %}
        </table>
    </div>

    <div class="card">
        <h2>Alerts</h2>
        <pre>{{ case_data.alerts }}</pre>
    </div>
</body>
</html>
"""


def export_html_report(case_data: dict, output_file: str) -> None:
    template = Template(HTML_TEMPLATE)
    rendered = template.render(case_data=case_data)

    with open(output_file, "w", encoding="utf-8") as file:
        file.write(rendered)