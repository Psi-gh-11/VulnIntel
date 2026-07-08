"""
Scan Completeness Analyzer — evaluates whether the ORIGINAL scan (not the
parser) was comprehensive, by detecting which scan modules/techniques were
actually used. Currently supports Nmap in depth; ZAP/Burp get a lighter check.
"""
import xml.etree.ElementTree as ET
import json

EXPECTED_NMAP_MODULES = {
    "service_detection": "Service/version detection (-sV)",
    "os_detection": "OS detection (-O)",
    "script_scan": "NSE script scanning (-sC or --script)",
    "vuln_script": "Vulnerability scripts (vulners/vulscan)",
    "ssl_check": "SSL/TLS enumeration (ssl-enum-ciphers)",
    "full_port_range": "Full port range scan (-p-)",
    "udp_scan": "UDP scanning (-sU)",
}

def analyze_nmap_completeness(file_path):
    result = {"modules_present": [], "modules_missing": [], "coverage_percent": 0, "recommendations": []}
    try:
        tree = ET.parse(file_path)
        root = tree.getroot()
    except ET.ParseError:
        result["recommendations"].append("File could not be parsed for completeness analysis.")
        return result

    args = root.get("args", "")
    scaninfo = root.find("scaninfo")
    services_scanned = int(scaninfo.get("numservices", 0)) if scaninfo is not None else 0

    found_service_detection = "-sV" in args or any(
        p.find("service") is not None for h in root.findall("host") for p in (h.find("ports") or []) if p.tag == "port"
    )
    found_os_detection = "-O" in args or root.find("host/os") is not None
    found_script_scan = "-sC" in args or "--script" in args
    found_vuln_script = any(
        s.get("id") in ("vulners", "vulscan")
        for h in root.findall("host") for p in (h.find("ports") or []) if p.tag == "port"
        for s in p.findall("script")
    )
    found_ssl_check = any(
        s.get("id", "").startswith("ssl-")
        for h in root.findall("host") for p in (h.find("ports") or []) if p.tag == "port"
        for s in p.findall("script")
    )
    found_full_range = "-p-" in args or services_scanned >= 65535
    found_udp = "-sU" in args

    checks = {
        "service_detection": found_service_detection,
        "os_detection": found_os_detection,
        "script_scan": found_script_scan,
        "vuln_script": found_vuln_script,
        "ssl_check": found_ssl_check,
        "full_port_range": found_full_range,
        "udp_scan": found_udp,
    }

    for key, present in checks.items():
        if present:
            result["modules_present"].append(EXPECTED_NMAP_MODULES[key])
        else:
            result["modules_missing"].append(EXPECTED_NMAP_MODULES[key])

    result["coverage_percent"] = round((sum(checks.values()) / len(checks)) * 100, 1)

    if not found_vuln_script:
        result["recommendations"].append("Re-run with --script vulners to detect CVEs directly, rather than relying on config-pattern rules alone.")
    if not found_udp:
        result["recommendations"].append("Consider a UDP scan (-sU) — many services (DNS, SNMP, NTP) only listen on UDP.")
    if not found_full_range:
        result["recommendations"].append("Scan was not full-range — consider -p- to avoid missing non-standard ports.")
    if not found_os_detection:
        result["recommendations"].append("OS detection (-O) was not used — asset profiling will be less accurate.")

    return result


def analyze_web_scanner_completeness(file_path, tool):
    """Lighter check for ZAP/Burp — looks at alert/issue count as a coverage proxy."""
    result = {"modules_present": [], "modules_missing": [], "coverage_percent": 50.0, "recommendations": []}
    try:
        if file_path.endswith(".json"):
            with open(file_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            count = len(data.get("site", [{}])[0].get("alerts", {}).get("alertitem", [])) if tool == "zap" else len(data if isinstance(data, list) else [])
        else:
            tree = ET.parse(file_path)
            root = tree.getroot()
            count = len(root.findall(".//alertitem")) if tool == "zap" else len(root.findall("issue"))

        if count == 0:
            result["recommendations"].append("Zero alerts/issues found — verify the scan actually completed and authentication (if required) was configured.")
            result["coverage_percent"] = 20.0
        elif count < 5:
            result["recommendations"].append("Low finding count — consider running an authenticated/active scan for deeper coverage.")
            result["coverage_percent"] = 55.0
        else:
            result["coverage_percent"] = 85.0
            result["modules_present"].append(f"{count} alerts/issues captured")
    except Exception:
        result["recommendations"].append("Could not evaluate scan depth for this file.")
    return result


def analyze_scan_completeness(tool, file_path):
    if tool == "nmap":
        return analyze_nmap_completeness(file_path)
    elif tool in ("zap", "burp"):
        return analyze_web_scanner_completeness(file_path, tool)
    return {"modules_present": [], "modules_missing": [], "coverage_percent": 50.0,
            "recommendations": [f"Completeness analysis not yet supported for {tool}."]}