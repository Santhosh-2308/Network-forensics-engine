from collections import defaultdict
import statistics
from app.utils.config import BEACON_MIN_REPEATS, BEACON_VARIANCE_RATIO


def detect_beaconing(flows: list[dict]) -> list[dict]:
    grouped = defaultdict(list)

    for flow in flows:
        key = (flow["src_ip"], flow["dst_ip"], flow["dst_port"])
        grouped[key].append(flow["start_time"])

    alerts = []

    for key, timestamps in grouped.items():
        timestamps = sorted(timestamps)

        if len(timestamps) < BEACON_MIN_REPEATS:
            continue

        intervals = [timestamps[i+1] - timestamps[i] for i in range(len(timestamps)-1)]
        if len(intervals) < 2:
            continue

        mean_interval = statistics.mean(intervals)
        stdev_interval = statistics.pstdev(intervals)

        if mean_interval <= 0:
            continue

        ratio = stdev_interval / mean_interval if mean_interval else 999

        if ratio <= BEACON_VARIANCE_RATIO:
            alerts.append({
                "alert_type": "beaconing",
                "src_ip": key[0],
                "dst_ip": key[1],
                "dst_port": key[2],
                "count": len(timestamps),
                "mean_interval": round(mean_interval, 4),
                "stdev_interval": round(stdev_interval, 4),
            })

    return alerts