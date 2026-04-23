from collections import defaultdict
from app.utils.config import (
    DNS_ENTROPY_THRESHOLD,
    DNS_LONG_QUERY_THRESHOLD,
    DNS_UNIQUE_SUBDOMAIN_THRESHOLD,
)
from app.utils.helpers import get_parent_domain


def detect_dns_tunneling(dns_records: list[dict]) -> list[dict]:
    grouped = defaultdict(list)

    for record in dns_records:
        query = record.get("query", "")
        if not query:
            continue
        parent = get_parent_domain(query)
        grouped[parent].append(record)

    alerts = []

    for parent_domain, records in grouped.items():
        unique_queries = len(set(record["query"] for record in records))
        long_queries = sum(
            1 for record in records
            if record["query_length"] >= DNS_LONG_QUERY_THRESHOLD
        )
        high_entropy = sum(
            1 for record in records
            if record["query_entropy"] >= DNS_ENTROPY_THRESHOLD
        )
        txt_queries = sum(1 for record in records if record["query_type"] == "16")
        nxdomain_count = sum(1 for record in records if record["rcode"] == 3)

        if unique_queries >= DNS_UNIQUE_SUBDOMAIN_THRESHOLD and (long_queries > 0 or high_entropy > 0):
            alerts.append({
                "alert_type": "dns_tunneling",
                "domain": parent_domain,
                "total_queries": len(records),
                "unique_queries": unique_queries,
                "long_queries": long_queries,
                "high_entropy_queries": high_entropy,
                "txt_queries": txt_queries,
                "nxdomain_count": nxdomain_count,
                "reason": "Possible DNS tunneling due to high-entropy/long/unique subdomain patterns",
            })

    return alerts