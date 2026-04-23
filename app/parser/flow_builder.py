from collections import defaultdict
from typing import Any


def _get_transport_ports(pkt: Any) -> tuple[int, int]:
    src_port = 0
    dst_port = 0

    if hasattr(pkt, "sport"):
        try:
            src_port = int(pkt.sport)
        except Exception:
            src_port = 0

    if hasattr(pkt, "dport"):
        try:
            dst_port = int(pkt.dport)
        except Exception:
            dst_port = 0

    return src_port, dst_port


def build_flows(packets: list[Any]) -> list[dict]:
    """
    Build 5-tuple based flows from packets.
    Flow key: (src_ip, dst_ip, src_port, dst_port, proto)
    """
    flows = defaultdict(lambda: {
        "timestamps": [],
        "packet_count": 0,
        "byte_count": 0,
        "tcp_flags": [],
    })

    for pkt in packets:
        if not pkt.haslayer("IP"):
            continue

        ip = pkt["IP"]
        src_ip = ip.src
        dst_ip = ip.dst
        proto = int(ip.proto)

        src_port, dst_port = _get_transport_ports(pkt)
        key = (src_ip, dst_ip, src_port, dst_port, proto)

        flows[key]["timestamps"].append(float(pkt.time))
        flows[key]["packet_count"] += 1
        flows[key]["byte_count"] += len(pkt)

        if pkt.haslayer("TCP") and hasattr(pkt["TCP"], "flags"):
            flows[key]["tcp_flags"].append(str(pkt["TCP"].flags))

    results = []
    for index, (key, value) in enumerate(flows.items(), start=1):
        timestamps = sorted(value["timestamps"])
        start_time = timestamps[0]
        end_time = timestamps[-1]
        duration = end_time - start_time if len(timestamps) > 1 else 0.0
        avg_packet_size = value["byte_count"] / value["packet_count"] if value["packet_count"] else 0.0

        results.append({
            "flow_id": f"flow_{index}",
            "src_ip": key[0],
            "dst_ip": key[1],
            "src_port": key[2],
            "dst_port": key[3],
            "proto": key[4],
            "start_time": start_time,
            "end_time": end_time,
            "duration": duration,
            "packet_count": value["packet_count"],
            "byte_count": value["byte_count"],
            "avg_packet_size": round(avg_packet_size, 2),
            "tcp_flags_seen": ",".join(sorted(set(value["tcp_flags"]))),
        })

    return results