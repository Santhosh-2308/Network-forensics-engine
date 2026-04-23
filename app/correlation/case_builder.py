def build_case(
    flows: list[dict],
    artifacts: dict,
    beaconing_alerts: list[dict],
    dns_alerts: list[dict],
    scan_alerts: list[dict],
    scores: dict,
    timeline: list[dict],
    graph_summary: dict,
) -> dict:
    return {
        "summary": {
            "flow_count": len(flows),
            "dns_records": len(artifacts.get("dns", [])),
            "http_records": len(artifacts.get("http", [])),
            "tls_records": len(artifacts.get("tls", [])),
            "beaconing_alerts": len(beaconing_alerts),
            "dns_tunneling_alerts": len(dns_alerts),
            "port_scan_alerts": len(scan_alerts),
        },
        "flows": flows,
        "artifacts": artifacts,
        "alerts": {
            "beaconing": beaconing_alerts,
            "dns_tunneling": dns_alerts,
            "port_scanning": scan_alerts,
        },
        "scores": scores,
        "timeline": timeline,
        "graph_summary": graph_summary,
    }