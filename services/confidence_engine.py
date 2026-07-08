"""
Parser Confidence Engine — scores how reliable a single extracted finding is,
using signals available offline: CVE presence, NVD match, KEV match, EPSS
availability, banner-based evidence, and multi-scanner corroboration.
"""
from backend.database import lookup_nvd_local, lookup_kev_local, lookup_epss_local

WEIGHTS = {
    "has_cve": 0.25,
    "nvd_match": 0.20,
    "cvss_present": 0.10,
    "kev_confirmed": 0.15,
    "epss_available": 0.10,
    "service_identified": 0.10,
    "not_banner_only": 0.10,
}

def score_finding_confidence(finding, is_multi_scanner_confirmed=False):
    reasons = {}
    cve = (finding.get("cve") or finding.get("CVE") or "").strip()
    description = (finding.get("description") or finding.get("Description") or "").lower()
    service = finding.get("service") or finding.get("Service") or ""
    cvss = finding.get("cvss") or finding.get("CVSS") or 0

    reasons["has_cve"] = WEIGHTS["has_cve"] if cve else 0.0
    nvd_row = lookup_nvd_local(cve) if cve else None
    reasons["nvd_match"] = WEIGHTS["nvd_match"] if nvd_row else 0.0
    reasons["cvss_present"] = WEIGHTS["cvss_present"] if float(cvss or 0) > 0 else 0.0
    kev_row = lookup_kev_local(cve) if cve else None
    reasons["kev_confirmed"] = WEIGHTS["kev_confirmed"] if kev_row else 0.0
    epss_val = lookup_epss_local(cve) if cve else 0.0
    reasons["epss_available"] = WEIGHTS["epss_available"] if epss_val else 0.0
    reasons["service_identified"] = WEIGHTS["service_identified"] if service else 0.0

    banner_markers = ["banner", "server banner", "trace enabled", "tls", "ssl", "cipher", "header"]
    is_banner_only = any(m in description for m in banner_markers) and not cve
    reasons["not_banner_only"] = 0.0 if is_banner_only else WEIGHTS["not_banner_only"]

    if is_multi_scanner_confirmed:
        reasons["multi_scanner_bonus"] = 0.10

    total = round(min(1.0, sum(reasons.values())), 2)

    explanation = []
    if reasons["has_cve"]: explanation.append("CVE identifier present")
    if reasons["nvd_match"]: explanation.append("matched against local NVD data")
    if reasons["kev_confirmed"]: explanation.append("confirmed in CISA KEV")
    if reasons["epss_available"]: explanation.append("EPSS score available")
    if is_banner_only: explanation.append("⚠ based on banner/header text only — recommend manual verification")
    if not cve: explanation.append("no CVE — configuration/heuristic finding")

    return {
        "score_percent": round(total * 100, 1),
        "level": "High" if total >= 0.7 else "Medium" if total >= 0.4 else "Low",
        "factors": reasons,
        "explanation": "; ".join(explanation) if explanation else "Limited evidence available.",
    }