def build_timeline(
    dns_records: list[dict],
    http_records: list[dict],
    tls_records: list[dict],
    beaconing_alerts: list[dict],
    dns_alerts: list[dict],
    scan_alerts: list[dict],
) -> list[dict]:
    timeline = []

    for record in dns_records:
        timeline.append({
            "timestamp": record.get("timestamp"),
            "event_type": "dns_query",
            "source": record.get("src_ip"),
            "destination": record.get("dst_ip"),
            "details": record.get("query", ""),
        })

    for record in http_records:
        timeline.append({
            "timestamp": record.get("timestamp"),
            "event_type": "http",
            "source": record.get("src_ip"),
            "destination": record.get("dst_ip"),
            "details": f'{record.get("method", "")} {record.get("host", "")}{record.get("uri", "")}'.strip(),
        })

    for record in tls_records:
        timeline.append({
            "timestamp": record.get("timestamp"),
            "event_type": "tls",
            "source": record.get("src_ip"),
            "destination": record.get("dst_ip"),
            "details": "Likely TLS session",
        })

    for alert in beaconing_alerts:
        timeline.append({
            "timestamp": None,
            "event_type": "alert_beaconing",
            "source": alert.get("src_ip"),
            "destination": alert.get("dst_ip"),
            "details": alert.get("reason", "Beaconing-like repeated communication detected"),
        })

    for alert in dns_alerts:
        timeline.append({
            "timestamp": None,
            "event_type": "alert_dns_tunneling",
            "source": alert.get("src_ip"),
            "destination": alert.get("domain"),
            "details": alert.get("reason", "Possible DNS tunneling detected"),
        })

    for alert in scan_alerts:
        timeline.append({
            "timestamp": None,
            "event_type": "alert_port_scan",
            "source": alert.get("src_ip"),
            "destination": alert.get("dst_ip"),
            "details": alert.get("reason", "Possible port scanning detected"),
        })

    return sorted(timeline, key=lambda x: (x["timestamp"] is None, x["timestamp"]))
