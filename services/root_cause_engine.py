"""
Root Cause Analysis Engine — clusters findings by shared underlying cause
using canonical product/version and keyword rules, so remediation effort
maps to root fixes instead of individual CVEs.
"""
from backend.database import get_conn

ROOT_CAUSE_RULES = [
    ("outdated_software", ["outdated", "end-of-life", "eol", "unsupported version"]),
    ("weak_tls", ["tlsv1.0", "tls 1.0", "weak cipher", "ssl", "deprecated protocol"]),
    ("missing_headers", ["security header", "csp", "content security policy", "x-frame-options", "hsts"]),
    ("weak_auth", ["authentication disabled", "no authentication", "default credential", "weak password"]),
    ("injection_flaw", ["sql injection", "command injection", "path traversal", "deserialization"]),
    ("exposed_admin", ["admin interface", "administrative", "management console", "exposed panel"]),
    ("info_disclosure", ["information disclosure", "banner", "trace enabled", "verbose error"]),
    ("smb_relay_risk", ["smb", "message signing", "relay"]),
]

def classify_root_cause(finding):
    text = " ".join([
        str(finding.get("Description") or ""),
        str(finding.get("CWE") or ""),
    ]).lower()
    for cause_id, keywords in ROOT_CAUSE_RULES:
        if any(kw in text for kw in keywords):
            return cause_id
    if finding.get("Canonical_Product") and finding.get("Canonical_Version"):
        return "outdated_software"  # fallback: versioned product with a CVE implies patchable root cause
    return "other"


ROOT_CAUSE_LABELS = {
    "outdated_software": "Outdated / Unsupported Software",
    "weak_tls": "Weak TLS/SSL Configuration",
    "missing_headers": "Missing HTTP Security Headers",
    "weak_auth": "Weak or Missing Authentication",
    "injection_flaw": "Injection Vulnerabilities",
    "exposed_admin": "Exposed Administrative Interface",
    "info_disclosure": "Information Disclosure",
    "smb_relay_risk": "SMB Relay Exposure",
    "other": "Uncategorized",
}


def cluster_by_root_cause(scan_id):
    conn = get_conn()
    rows = [dict(r) for r in conn.execute(
        "SELECT * FROM Vulnerabilities WHERE Scan_ID=? AND Status!='Resolved'", (scan_id,)
    ).fetchall()]
    conn.close()

    clusters = {}
    for row in rows:
        cause = classify_root_cause(row)
        if cause not in clusters:
            clusters[cause] = {
                "cause_id": cause,
                "label": ROOT_CAUSE_LABELS[cause],
                "affected_hosts": set(),
                "affected_products": set(),
                "finding_ids": [],
                "cumulative_risk": 0.0,
                "count": 0,
            }
        c = clusters[cause]
        c["affected_hosts"].add(row["Host"] or "unknown")
        if row.get("Canonical_Product"):
            c["affected_products"].add(row["Canonical_Product"])
        c["finding_ids"].append(row["Vuln_ID"])
        c["cumulative_risk"] += row["Risk_Score"] or 0
        c["count"] += 1

    result = []
    for c in clusters.values():
        c["affected_hosts"] = list(c["affected_hosts"])
        c["affected_products"] = list(c["affected_products"])
        c["cumulative_risk"] = round(c["cumulative_risk"], 1)
        c["avg_risk"] = round(c["cumulative_risk"] / c["count"], 1) if c["count"] else 0
        c["estimated_improvement"] = round(min(100, c["cumulative_risk"] / max(1, sum(x["cumulative_risk"] for x in clusters.values())) * 100), 1)
        result.append(c)

    return sorted(result, key=lambda x: x["cumulative_risk"], reverse=True)