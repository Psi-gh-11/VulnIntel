import json
import re


def _safe_get(d, *keys, default=""):
    """Try multiple keys safely for dict/Row-like objects."""
    for k in keys:
        if isinstance(d, dict) and k in d:
            val = d[k]
            return "" if val is None else val
    return default


def normalize_common_finding(data):
    """
    Converts ANY tool output into a unified vulnerability format
    compatible with your VAIRP pipeline.
    """

    return {
        "Host": _safe_get(data, "host", "Host", "target", "ip"),
        "Port": str(_safe_get(data, "port", "Port", "")),
        "Service": _safe_get(data, "service", "Service", "product"),
        "Severity": _safe_get(data, "severity", "Severity", "risk", "Risk"),
        "Description": _safe_get(data, "description", "Description", "detail", "msg"),
        "CVE": _safe_get(data, "cve", "CVE", ""),
        "CWE": _safe_get(data, "cwe", "CWE", ""),
        "Risk_Score": float(_safe_get(data, "risk_score", "score", default=0.0) or 0.0),
        "CVSS": float(_safe_get(data, "cvss", "CVSS", default=0.0) or 0.0),
    }


# ----------------------------
# OPENVAS PARSER
# ----------------------------
def parse_openvas(raw_data):
    findings = []

    try:
        if isinstance(raw_data, str):
            raw_data = json.loads(raw_data)

        for item in raw_data.get("report", {}).get("results", []):
            findings.append(normalize_common_finding({
                "host": item.get("host"),
                "port": item.get("port"),
                "service": item.get("nvt", {}).get("name"),
                "severity": item.get("severity"),
                "description": item.get("description"),
                "cve": ",".join(item.get("nvt", {}).get("cve", [])) if isinstance(item.get("nvt", {}).get("cve"), list) else item.get("nvt", {}).get("cve"),
                "cwe": item.get("nvt", {}).get("cwe"),
                "risk_score": item.get("severity", 0),
                "cvss": item.get("nvt", {}).get("cvss_base", 0),
            }))
    except Exception:
        pass

    return findings


# ----------------------------
# NIKTO PARSER
# ----------------------------
def parse_nikto(raw_output):
    findings = []

    lines = raw_output.splitlines() if isinstance(raw_output, str) else []

    for line in lines:
        if not line.strip():
            continue

        # Nikto typical format parsing (best-effort)
        findings.append(normalize_common_finding({
            "host": "",
            "port": "",
            "service": "http",
            "severity": "Medium" if "OSVDB" in line or "vulnerable" in line.lower() else "Low",
            "description": line.strip(),
            "cve": "",
            "cwe": "",
            "risk_score": 5.0 if "OSVDB" in line else 2.0,
            "cvss": 0.0,
        }))

    return findings


# ----------------------------
# SQLMAP PARSER
# ----------------------------
def parse_sqlmap(raw_output):
    findings = []
    if isinstance(raw_output, str):
        lines = raw_output.splitlines()
    else:
        lines = []

    injection_pattern = re.compile(r"(parameter|payload|inject|sql)", re.IGNORECASE)
    dbms_pattern = re.compile(r"(back-end DBMS|banner|current user|current database|is DBA)", re.IGNORECASE)
    waf_pattern = re.compile(r"(WAF|IPS|firewall detected)", re.IGNORECASE)

    for line in lines:
        line = line.strip()
        if not line:
            continue
        if injection_pattern.search(line):
            findings.append(normalize_common_finding({
                "host": "", "port": "", "service": "database",
                "severity": "High", "description": line,
                "cve": "", "cwe": "SQL Injection", "risk_score": 8.5, "cvss": 9.0,
            }))
        elif dbms_pattern.search(line):
            findings.append(normalize_common_finding({
                "host": "", "port": "", "service": "database",
                "severity": "Medium", "description": f"Information disclosure via sqlmap: {line}",
                "cve": "", "cwe": "CWE-200", "risk_score": 5.0, "cvss": 5.3,
            }))
        elif waf_pattern.search(line):
            findings.append(normalize_common_finding({
                "host": "", "port": "", "service": "database",
                "severity": "Low", "description": f"WAF/IPS interference noted: {line}",
                "cve": "", "cwe": None, "risk_score": 2.0, "cvss": 0.0,
            }))

    return findings

# ----------------------------
# GENERIC FALLBACK PARSER
# ----------------------------
def parse_generic(raw_data):
    """
    Used when user selects 'others'
    Accepts list/dict/JSON/log lines
    """

    findings = []

    try:
        if isinstance(raw_data, str):
            try:
                raw_data = json.loads(raw_data)
            except:
                raw_data = raw_data.splitlines()

        if isinstance(raw_data, list):
            for item in raw_data:
                if isinstance(item, dict):
                    findings.append(normalize_common_finding(item))
                else:
                    findings.append(normalize_common_finding({
                        "description": str(item),
                        "severity": "Info"
                    }))

        elif isinstance(raw_data, dict):
            findings.append(normalize_common_finding(raw_data))

    except Exception:
        pass

    return findings


# ----------------------------
# MAIN ENTRY POINT
# ----------------------------
def parse_tool_output(tool_name, raw_data):
    tool_name = (tool_name or "").lower()

    if "openvas" in tool_name:
        return parse_openvas(raw_data)

    if "nikto" in tool_name:
        return parse_nikto(raw_data)

    if "sqlmap" in tool_name:
        return parse_sqlmap(raw_data)

    # fallback
    return parse_generic(raw_data)