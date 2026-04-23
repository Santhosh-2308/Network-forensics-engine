from typing import Any
from app.utils.helpers import shannon_entropy


def extract_dns_artifacts(packets: list[Any]) -> list[dict]:
    dns_records = []

    for pkt in packets:
        if not (pkt.haslayer("IP") and pkt.haslayer("DNS")):
            continue

        dns = pkt["DNS"]

        # ✅ SAFE CHECK (IMPORTANT FIX)
        if dns.qdcount == 0 or dns.qd is None:
            continue

        try:
            qname = dns.qd.qname.decode(errors="ignore").rstrip(".")
        except Exception:
            continue

        try:
            qtype = str(dns.qd.qtype)
        except Exception:
            qtype = ""

        rcode = getattr(dns, "rcode", None)

        answers = []
        if dns.ancount > 0 and dns.an is not None:
            try:
                for i in range(int(dns.ancount)):
                    rr = dns.an[i]
                    if hasattr(rr, "rdata"):
                        answers.append(str(rr.rdata))
            except Exception:
                pass

        dns_records.append({
            "timestamp": float(pkt.time),
            "src_ip": pkt["IP"].src,
            "dst_ip": pkt["IP"].dst,
            "query": qname,
            "query_type": qtype,
            "rcode": rcode,
            "answers": answers,
            "query_length": len(qname),
            "query_entropy": round(shannon_entropy(qname), 4),
        })

    return dns_records


def extract_http_artifacts(packets: list[Any]) -> list[dict]:
    http_records = []

    for pkt in packets:
        if not (pkt.haslayer("IP") and pkt.haslayer("TCP") and pkt.haslayer("Raw")):
            continue

        try:
            payload = bytes(pkt["Raw"].load).decode(errors="ignore")
        except Exception:
            continue

        lines = payload.splitlines()
        if not lines:
            continue

        first_line = lines[0]
        http_methods = ("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ")
        if not first_line.startswith(http_methods) and not first_line.startswith("HTTP/"):
            continue

        host = ""
        user_agent = ""
        uri = ""
        method = ""
        status_code = ""

        if first_line.startswith(http_methods):
            parts = first_line.split()
            if len(parts) >= 2:
                method = parts[0]
                uri = parts[1]
        elif first_line.startswith("HTTP/"):
            parts = first_line.split()
            if len(parts) >= 2:
                status_code = parts[1]

        for line in lines[1:]:
            lower = line.lower()
            if lower.startswith("host:"):
                host = line.split(":", 1)[1].strip()
            elif lower.startswith("user-agent:"):
                user_agent = line.split(":", 1)[1].strip()

        http_records.append({
            "timestamp": float(pkt.time),
            "src_ip": pkt["IP"].src,
            "dst_ip": pkt["IP"].dst,
            "src_port": int(pkt["TCP"].sport),
            "dst_port": int(pkt["TCP"].dport),
            "method": method,
            "uri": uri,
            "status_code": status_code,
            "host": host,
            "user_agent": user_agent,
        })

    return http_records


def extract_tls_artifacts(packets: list[Any]) -> list[dict]:
    tls_records = []

    for pkt in packets:
        if not (pkt.haslayer("IP") and pkt.haslayer("TCP")):
            continue

        sport = int(pkt["TCP"].sport)
        dport = int(pkt["TCP"].dport)

        if 443 not in (sport, dport):
            continue

        tls_records.append({
            "timestamp": float(pkt.time),
            "src_ip": pkt["IP"].src,
            "dst_ip": pkt["IP"].dst,
            "src_port": sport,
            "dst_port": dport,
            "likely_tls": True,
        })

    return tls_records


def extract_protocol_artifacts(packets: list[Any]) -> dict:
    return {
        "dns": extract_dns_artifacts(packets),
        "http": extract_http_artifacts(packets),
        "tls": extract_tls_artifacts(packets),
    }