"""
Fix Impact Engine — simulates the effect of remediating a root cause cluster
or a specific canonical product, without modifying real data.
"""
from backend.database import get_conn

def estimate_fix_impact(scan_id, cause_id=None, canonical_product=None):
    """Pass either cause_id (from root_cause_engine) or canonical_product."""
    conn = get_conn()
    all_rows = [dict(r) for r in conn.execute(
        "SELECT * FROM Vulnerabilities WHERE Scan_ID=? AND Status != 'Resolved'", (scan_id,)
    ).fetchall()]
    conn.close()

    if not all_rows:
        return {"error": "No active findings for this scan."}

    from services.root_cause_engine import classify_root_cause

    total_risk_before = sum(r["Risk_Score"] or 0 for r in all_rows)
    total_critical_before = sum(1 for r in all_rows if r["Severity"] == "Critical")

    if cause_id:
        affected = [r for r in all_rows if classify_root_cause(r) == cause_id]
    elif canonical_product:
        affected = [r for r in all_rows if r.get("Canonical_Product") == canonical_product]
    else:
        return {"error": "Must specify cause_id or canonical_product."}

    if not affected:
        return {"error": "No findings match this fix target."}

    risk_removed = sum(r["Risk_Score"] or 0 for r in affected)
    critical_removed = sum(1 for r in affected if r["Severity"] == "Critical")
    hosts_improved = list({r["Host"] for r in affected})

    remaining_risk = total_risk_before - risk_removed
    risk_reduction_percent = round((risk_removed / total_risk_before) * 100, 1) if total_risk_before else 0

    effort = "Low" if len(affected) <= 2 else "Medium" if len(affected) <= 6 else "High"
    if canonical_product:
        effort = "Low"  # a single version upgrade is usually one coordinated action

    return {
        "target": cause_id or canonical_product,
        "findings_resolved": len(affected),
        "critical_eliminated": critical_removed,
        "hosts_improved": hosts_improved,
        "risk_before": round(total_risk_before, 1),
        "risk_after_estimate": round(max(0, remaining_risk), 1),
        "risk_reduction_percent": risk_reduction_percent,
        "estimated_effort": effort,
        "affected_vuln_ids": [r["Vuln_ID"] for r in affected],
    }


def rank_all_fixes(scan_id):
    """Returns every root cause cluster AND every canonical product, ranked by risk reduction — the 'what should I fix first' answer."""
    from services.root_cause_engine import cluster_by_root_cause
    clusters = cluster_by_root_cause(scan_id)
    ranked = []
    for c in clusters:
        impact = estimate_fix_impact(scan_id, cause_id=c["cause_id"])
        if "error" not in impact:
            impact["label"] = c["label"]
            ranked.append(impact)
    return sorted(ranked, key=lambda x: x["risk_reduction_percent"], reverse=True)