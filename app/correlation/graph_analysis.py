import networkx as nx


def build_communication_graph(flows: list[dict]) -> nx.DiGraph:
    graph = nx.DiGraph()

    for flow in flows:
        src = flow["src_ip"]
        dst = flow["dst_ip"]

        if graph.has_edge(src, dst):
            graph[src][dst]["weight"] += flow["packet_count"]
            graph[src][dst]["bytes"] += flow["byte_count"]
        else:
            graph.add_edge(src, dst, weight=flow["packet_count"], bytes=flow["byte_count"])

    return graph


def summarize_graph(graph: nx.DiGraph) -> dict:
    return {
        "node_count": graph.number_of_nodes(),
        "edge_count": graph.number_of_edges(),
        "top_degree_nodes": sorted(graph.degree, key=lambda x: x[1], reverse=True)[:10],
    }