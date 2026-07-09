"""
Correlates findings across scanners for the same host into unified profiles,
using the canonical product/protocol fields from the Normalization Engine.
"""
from backend.database import get_conn

def build_host_profiles(scan_id):
    """Groups all findings in a scan by Host, merging cross-scanner evidence."""
    conn = get_conn()
    rows = [dict(r) for r in conn.execute(
        "SELECT * FROM Vulnerabilities WHERE Scan_ID=? ORDER BY Host, Risk_Score DESC", (scan_id,)
    ).fetchall()]
    conn.close()

    profiles = {}
    for row in rows:
        host = row["Host"] or "unknown"
        if host not in profiles:
            profiles[host] = {
                "host": host,
                "sources": set(),
                "products": {},         # canonical_product -> {versions, ports, findings[]}
                "total_findings": 0,
                "critical_count": 0,
                "high_count": 0,
                "kev_count": 0,
                "max_risk": 0.0,
                "cves": set(),
                "cwes": set(),
            }
        p = profiles[host]
        p["sources"].add(row.get("Category", "unknown"))
        p["total_findings"] += 1
        if row["Severity"] == "Critical": p["critical_count"] += 1
        if row["Severity"] == "High": p["high_count"] += 1
        p["max_risk"] = max(p["max_risk"], row["Risk_Score"] or 0)
        if row["CVE"]: p["cves"].add(row["CVE"])
        if row["CWE"]: p["cwes"].add(row["CWE"])

        product = row.get("Canonical_Product") or "unknown"
        if product not in p["products"]:
            p["products"][product] = {"versions": set(), "ports": set(), "finding_ids": []}
        prod = p["products"][product]
        if row.get("Canonical_Version"):
            prod["versions"].add(row["Canonical_Version"])
        if row.get("Port"):
            prod["ports"].add(str(row["Port"]))
        prod["finding_ids"].append(row["Vuln_ID"])

    # convert sets to lists for JSON serialization
    result = []
    for host, p in profiles.items():
        p["sources"] = list(p["sources"])
        p["cves"] = list(p["cves"])
        p["cwes"] = list(p["cwes"])
        for prod in p["products"].values():
            prod["versions"] = list(prod["versions"])
            prod["ports"] = list(prod["ports"])
        result.append(p)

    return sorted(result, key=lambda x: x["max_risk"], reverse=True)


def deduplicate_cross_scanner(scan_id):
    """
    Flags likely duplicate findings reported by different scanners for the
    same host+canonical_product+CVE, keeping the highest-confidence one.
    Returns count of duplicates flagged (does not delete — preserves evidence).
    """
    conn = get_conn()
    rows = [dict(r) for r in conn.execute(
        "SELECT Vuln_ID, Host, Canonical_Product, CVE, Confidence FROM Vulnerabilities WHERE Scan_ID=? AND CVE IS NOT NULL", (scan_id,)
    ).fetchall()]

    seen = {}
    dup_count = 0
    for row in rows:
        key = (row["Host"], row["Canonical_Product"], row["CVE"])
        if key not in seen:
            seen[key] = row
        else:
            dup_count += 1
            existing = seen[key]
            keep = row if (row["Confidence"] or 0) > (existing["Confidence"] or 0) else existing
            drop = existing if keep is row else row
            conn.execute("UPDATE Vulnerabilities SET Status='Duplicate (cross-scanner)' WHERE Vuln_ID=?", (drop["Vuln_ID"],))
            seen[key] = keep

    conn.commit()
    conn.close()
    return dup_count