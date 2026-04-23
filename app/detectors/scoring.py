from collections import defaultdict
from app.utils.helpers import severity_from_score


def score_entities(beaconing_alerts: list[dict], dns_alerts: list[dict], scan_alerts: list[dict]) -> dict:
    host_scores = defaultdict(int)
    domain_scores = defaultdict(int)

    for alert in beaconing_alerts:
        host_scores[alert["src_ip"]] += 30
        host_scores[alert["dst_ip"]] += 10

    for alert in dns_alerts:
        domain_scores[alert["domain"]] += 35

    for alert in scan_alerts:
        host_scores[alert["src_ip"]] += 25

    host_results = []
    for host, score in host_scores.items():
        host_results.append({
            "entity_type": "host",
            "entity": host,
            "score": score,
            "severity": severity_from_score(score),
        })

    domain_results = []
    for domain, score in domain_scores.items():
        domain_results.append({
            "entity_type": "domain",
            "entity": domain,
            "score": score,
            "severity": severity_from_score(score),
        })

    return {
        "hosts": sorted(host_results, key=lambda x: x["score"], reverse=True),
        "domains": sorted(domain_results, key=lambda x: x["score"], reverse=True),
    }