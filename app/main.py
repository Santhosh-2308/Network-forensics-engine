import argparse
from app.utils.config import DEFAULT_OUTPUT_DIR
from app.utils.helpers import ensure_dir
from app.parser.pcap_reader import read_packets
from app.parser.flow_builder import build_flows
from app.parser.protocol_extractors import extract_protocol_artifacts
from app.detectors.beaconing import detect_beaconing
from app.detectors.dns_tunneling import detect_dns_tunneling
from app.detectors.scanning import detect_port_scanning
from app.detectors.scoring import score_entities
from app.correlation.timeline import build_timeline
from app.correlation.graph_analysis import build_communication_graph, summarize_graph
from app.correlation.case_builder import build_case
from app.reporting.json_export import export_json
from app.reporting.csv_export import export_csv
from app.reporting.html_report import export_html_report


def run_pipeline(pcap_file: str, output_dir: str) -> None:
    ensure_dir(output_dir)

    print(f"[+] Reading packets from: {pcap_file}")
    packets = read_packets(pcap_file)

    print("[+] Building flows")
    flows = build_flows(packets)

    print("[+] Extracting protocol artifacts")
    artifacts = extract_protocol_artifacts(packets)

    print("[+] Running detectors")
    beaconing_alerts = detect_beaconing(flows)
    dns_alerts = detect_dns_tunneling(artifacts["dns"])
    scan_alerts = detect_port_scanning(flows)

    print("[+] Scoring entities")
    scores = score_entities(beaconing_alerts, dns_alerts, scan_alerts)

    print("[+] Building timeline and graph summary")
    timeline = build_timeline(
        artifacts["dns"],
        artifacts["http"],
        artifacts["tls"],
        beaconing_alerts,
        dns_alerts,
        scan_alerts,
    )
    graph = build_communication_graph(flows)
    graph_summary = summarize_graph(graph)

    print("[+] Building case object")
    case_data = build_case(
        flows=flows,
        artifacts=artifacts,
        beaconing_alerts=beaconing_alerts,
        dns_alerts=dns_alerts,
        scan_alerts=scan_alerts,
        scores=scores,
        timeline=timeline,
        graph_summary=graph_summary,
    )

    print("[+] Exporting outputs")
    export_csv(flows, f"{output_dir}/flows.csv")
    export_csv(artifacts["dns"], f"{output_dir}/dns_artifacts.csv")
    export_csv(artifacts["http"], f"{output_dir}/http_artifacts.csv")
    export_csv(artifacts["tls"], f"{output_dir}/tls_artifacts.csv")
    export_csv(timeline, f"{output_dir}/timeline.csv")
    export_json(case_data, f"{output_dir}/case_report.json")
    export_html_report(case_data, f"{output_dir}/report.html")

    print("[+] Done")
    print(f"    Flows: {len(flows)}")
    print(f"    DNS artifacts: {len(artifacts['dns'])}")
    print(f"    HTTP artifacts: {len(artifacts['http'])}")
    print(f"    TLS artifacts: {len(artifacts['tls'])}")
    print(f"    Beaconing alerts: {len(beaconing_alerts)}")
    print(f"    DNS tunneling alerts: {len(dns_alerts)}")
    print(f"    Port scan alerts: {len(scan_alerts)}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Network Forensics Engine")
    parser.add_argument("pcap_file", help="Path to PCAP/PCAPNG file")
    parser.add_argument(
        "--output-dir",
        default=DEFAULT_OUTPUT_DIR,
        help="Directory to store outputs",
    )
    args = parser.parse_args()

    run_pipeline(args.pcap_file, args.output_dir)


if __name__ == "__main__":
    main()