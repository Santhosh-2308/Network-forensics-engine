from collections import defaultdict
from app.utils.config import SCAN_PORT_THRESHOLD, SCAN_TIME_WINDOW_SECONDS


def detect_port_scanning(flows: list[dict]) -> list[dict]:
    """
    Detect simple scan behavior:
    one source contacting many destination ports in short time.
    """
    grouped = defaultdict(list)

    for flow in flows:
        grouped[flow["src_ip"]].append(flow)

    alerts = []

    for src_ip, src_flows in grouped.items():
        src_flows = sorted(src_flows, key=lambda x: x["start_time"])

        for i in range(len(src_flows)):
            start = src_flows[i]["start_time"]
            ports = set()
            destinations = set()

            for j in range(i, len(src_flows)):
                if src_flows[j]["start_time"] - start > SCAN_TIME_WINDOW_SECONDS:
                    break
                ports.add((src_flows[j]["dst_ip"], src_flows[j]["dst_port"]))
                destinations.add(src_flows[j]["dst_ip"])

            if len(ports) >= SCAN_PORT_THRESHOLD:
                alerts.append({
                    "alert_type": "port_scan",
                    "src_ip": src_ip,
                    "unique_ip_port_targets": len(ports),
                    "unique_destinations": len(destinations),
                    "window_seconds": SCAN_TIME_WINDOW_SECONDS,
                    "reason": "High number of distinct targets contacted in a short time window",
                })
                break

    return alerts