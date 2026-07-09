"""
Asset Intelligence Engine — builds a full profile per host across ALL of a
user's scans (not just one), including health score and scan history.
"""
from backend.database import get_conn

def get_all_assets(user_id):
    conn = get_conn()
    rows = [dict(r) for r in conn.execute(
        "SELECT * FROM Vulnerabilities WHERE User_ID=? AND Status != 'Resolved'", (user_id,)
    ).fetchall()]
    conn.close()

    assets = {}
    for row in rows:
        host = row["Host"] or "unknown"
        if host not in assets:
            assets[host] = {
                "host": host, "total_findings": 0, "critical": 0, "high": 0,
                "medium": 0, "low": 0, "kev_count": 0, "max_risk": 0.0,
                "products": set(), "scan_ids": set(), "cwes": set(),
            }
        a = assets[host]
        a["total_findings"] += 1
        sev = row["Severity"] or "Info"
        if sev == "Critical": a["critical"] += 1
        elif sev == "High": a["high"] += 1
        elif sev == "Medium": a["medium"] += 1
        elif sev == "Low": a["low"] += 1
        a["max_risk"] = max(a["max_risk"], row["Risk_Score"] or 0)
        if row.get("Canonical_Product"):
            a["products"].add(row["Canonical_Product"])
        a["scan_ids"].add(row["Scan_ID"])
        if row["CWE"]:
            a["cwes"].add(row["CWE"])

    result = []
    for host, a in assets.items():
        a["products"] = list(a["products"])
        a["scan_count"] = len(a["scan_ids"])
        a["scan_ids"] = list(a["scan_ids"])
        a["cwes"] = list(a["cwes"])
        # Health score: 100 minus weighted penalty per severity, floor 0
        penalty = (a["critical"] * 25) + (a["high"] * 12) + (a["medium"] * 5) + (a["low"] * 1)
        a["health_score"] = max(0, round(100 - penalty, 1))
        a["health_label"] = "Critical" if a["health_score"] < 30 else "Poor" if a["health_score"] < 60 else "Fair" if a["health_score"] < 85 else "Good"
        result.append(a)

    return sorted(result, key=lambda x: x["health_score"])


def get_asset_detail(user_id, host):
    conn = get_conn()
    findings = [dict(r) for r in conn.execute(
        """SELECT v.*, e.EPSS_Score, e.KEV_Flag, e.LLM_Summary, e.LLM_Remediation
           FROM Vulnerabilities v LEFT JOIN Enrichment e ON v.Vuln_ID = e.Vuln_ID
           WHERE v.User_ID=? AND v.Host=? ORDER BY v.Risk_Score DESC""",
        (user_id, host)
    ).fetchall()]
    scans = [dict(r) for r in conn.execute(
        "SELECT DISTINCT s.* FROM Scans s JOIN Vulnerabilities v ON s.Scan_ID=v.Scan_ID WHERE v.User_ID=? AND v.Host=? ORDER BY s.Scanned_At DESC",
        (user_id, host)
    ).fetchall()]
    conn.close()
    return {"host": host, "findings": findings, "scan_history": scans}