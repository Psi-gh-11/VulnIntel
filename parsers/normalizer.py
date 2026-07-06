"""
The normalizer is the router.
main.py calls normalize(tool, file_path) and gets back
a clean list of dicts regardless of which tool produced the file.

Every finding dict has exactly these keys:
    cve, cvss, cwe, severity, host, port, protocol, service, description

All downstream code (enrichment, DB insert) depends on this contract.
If you add a new parser, make it output this same structure.
"""

import re

from parsers.nmap_parser import parse_nmap
from parsers.zap_parser  import parse_zap
from parsers.burp_parser import parse_burp

SUPPORTED_TOOLS = ("nmap", "zap", "burp")


def normalize(tool, file_path):
    """
    Route to the correct parser, return normalized findings list.
    Raises ValueError on unsupported tool.
    """
    if tool == "nmap":
        raw = parse_nmap(file_path)
    elif tool == "zap":
        raw = parse_zap(file_path)
    elif tool == "burp":
        raw = parse_burp(file_path)
    else:
        raise ValueError(f"Unsupported tool: {tool}. "
                         f"Must be one of {SUPPORTED_TOOLS}")

    clean = []
    seen = set()
    for f in raw:
        normalized = {
            "cve":         f.get("cve"),
            "cvss":        float(f.get("cvss") or 0.0),
            "cwe":         f.get("cwe"),
            "severity":    normalize_severity(f.get("severity", "Info")),
            "host":        f.get("host", "Unknown"),
            "port":        str(f.get("port", "")),
            "protocol":    f.get("protocol", ""),
            "service":     f.get("service", ""),
            "description": f.get("description", ""),
        }
        normalized["category"] = classify_finding_type(normalized)
        normalized["confidence"] = derive_confidence(normalized)
        normalized["exposure"] = derive_exposure(normalized)
        normalized["source"] = tool
        normalized["detection_method"] = derive_detection_method(tool, normalized)
        normalized["verification"] = derive_verification(normalized)

        dedupe_key = build_dedupe_key(normalized)
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)
        clean.append(normalized)

    return clean


def normalize_severity(value):
    if not value:
        return "Info"
    value = str(value).strip().lower()
    mapping = {
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
        "info": "Info",
        "informational": "Info",
        "observation": "Info",
    }
    return mapping.get(value, "Info")


def classify_finding_type(finding):
    text = " ".join([
        finding.get("description") or "",
        finding.get("cve") or "",
        finding.get("service") or "",
    ]).lower()

    if finding.get("cve"):
        return "vulnerability"
    if any(keyword in text for keyword in ["cve", "vulnerability", "sql injection", "path traversal", "exploit", "xss", "command injection", "deserialization", "csrf", "remote code"]):
        return "vulnerability"
    if any(keyword in text for keyword in ["tls", "ssl", "cipher", "certificate", "header", "trace", "banner", "disclosure", "misconfig", "configuration", "protocol", "weak", "enabled"]):
        return "configuration"
    if finding.get("severity") in {"Info", "Info"}:
        return "observation"
    return "informational"


def derive_confidence(finding):
    description = (finding.get("description") or "").lower()
    if finding.get("cve"):
        base = 0.9
    elif finding.get("category") == "vulnerability":
        base = 0.75
    elif finding.get("category") == "configuration":
        base = 0.6
    elif finding.get("category") == "observation":
        base = 0.25
    else:
        base = 0.4

    if any(keyword in description for keyword in ["banner", "server banner", "trace enabled", "tls 1.0", "cipher", "header"]):
        base -= 0.15
    return round(max(0.1, min(0.95, base)), 2)


def derive_exposure(finding):
    port = str(finding.get("port") or "")
    protocol = (finding.get("protocol") or "").lower()
    if port in {"80", "443", "8080", "8443"}:
        base = 0.8
    elif protocol in {"http", "https"}:
        base = 0.6
    else:
        base = 0.5

    if finding.get("category") == "observation":
        base *= 0.6
    elif finding.get("category") == "configuration":
        base *= 0.75
    return round(max(0.1, min(1.0, base)), 2)


def derive_detection_method(tool, finding):
    if tool == "nmap" and finding.get("cve"):
        return "verified-script"
    if tool == "zap":
        return "active-scan"
    if tool == "burp":
        return "issue-detection"
    return "heuristic"


def derive_verification(finding):
    if finding.get("cve"):
        return "verified-cve"
    if finding.get("category") == "configuration":
        return "heuristic"
    if finding.get("category") == "observation":
        return "banner-based"
    return "heuristic"


def build_dedupe_key(finding):
    description = re.sub(r"\s+", " ", (finding.get("description") or "").strip().lower())
    host = (finding.get("host") or "unknown").strip().lower()
    port = str(finding.get("port") or "")
    service = (finding.get("service") or "").strip().lower()
    cve = (finding.get("cve") or "").strip().lower()
    category = (finding.get("category") or "").lower()
    return (host, port, service, cve or description, category)