import networkx as nx

CHAIN_RULES = {  # CWE/keyword → attacker capability gained
    "remote code": "shell", "rce": "shell", "sql injection": "credentials",
    "authentication": "credentials", "privilege": "priv-esc",
    "traversal": "file-access", "deserialization": "shell",
}

def infer_capability(finding):
    text = (str(finding.get("Description","")) + str(finding.get("CWE",""))).lower()
    for kw, cap in CHAIN_RULES.items():
        if kw in text:
            return cap
    return "exposure"

def build_attack_graph(vulns, asset_criticality_map):
    G = nx.DiGraph()
    G.add_node("internet")
    for v in vulns:
        node = f"{v['Host']}:{v['Port']}"
        cap = infer_capability(v)
        G.add_node(node, risk=v.get("Risk_Score",0), cve=v.get("CVE"), cap=cap)
        G.add_edge("internet", node, weight=100-(v.get("Risk_Score",0) or 0))
        if cap in ("shell","credentials"):
            for target_host, crit in asset_criticality_map.items():
                if crit in ("High","Critical") and target_host != v["Host"]:
                    G.add_edge(node, f"{target_host}:*", weight=50)
    return G

def find_choke_point(G):
    targets = [n for n in G.nodes if n.endswith(":*")]
    if not targets: return None
    counts = {}
    for t in targets:
        for path in nx.all_simple_paths(G, "internet", t, cutoff=5):
            for n in path[1:-1]:
                counts[n] = counts.get(n,0)+1
    return max(counts, key=counts.get) if counts else None

def graph_to_json(G, choke_point):
    nodes = [{"id": n, "risk": G.nodes[n].get("risk",0), "cve": G.nodes[n].get("cve"),
              "cap": G.nodes[n].get("cap"), "is_choke": n == choke_point} for n in G.nodes]
    edges = [{"from": u, "to": v} for u, v in G.edges]
    return {"nodes": nodes, "edges": edges, "choke_point": choke_point}