import xml.etree.ElementTree as ET
import html
import re

def parse_burp(file_path):
    """
    Parses Burp Suite XML export.

    Burp XML structure:
    <issues burpVersion="..." exportTime="...">
      <issue>
        <serialNumber>123456</serialNumber>
        <type>2097920</type>
        <name>SQL injection</name>
        <host ip="93.184.216.34">http://target.com</host>
        <path>/search</path>
        <location>Parameter: q</location>
        <severity>High</severity>
        <confidence>Certain</confidence>
        <issueBackground>...</issueBackground>
        <remediationBackground>...</remediationBackground>
        <references>...</references>
        <vulnerabilityClassifications>CWE-89</vulnerabilityClassifications>
      </issue>
    </issues>
    """
    findings = []

    try:
        tree = ET.parse(file_path)
        root = tree.getroot()
    except ET.ParseError as e:
        print(f"[Burp Parser] XML parse error: {e}")
        return findings

    for issue in root.findall("issue"):
        name       = _text(issue, "name", "Unknown Issue")
        severity   = _text(issue, "severity", "Info")
        background = _text(issue, "issueBackground", "")
        remediation= _text(issue, "remediationBackground", "")
        location   = _text(issue, "location", "")
        path       = _text(issue, "path", "/")

        # Host element contains both ip attr and the URL as text
        host_el    = issue.find("host")
        host_url   = host_el.text.strip() if (host_el is not None and host_el.text) else "Unknown"
        host_ip    = host_el.get("ip", host_url) if host_el is not None else host_url

        # CWE from vulnerabilityClassifications — may be like "CWE-89: SQL Injection"
        cwe_raw    = _text(issue, "vulnerabilityClassifications", "")
        cwe        = extract_cwe(cwe_raw)

        # CVE from references field — Burp sometimes includes CVE refs
        refs       = _text(issue, "references", "")
        cve        = extract_cve(refs)

        # Clean HTML tags from description fields
        description = clean_html(f"{name}. {background[:400]}")
        cvss        = severity_to_cvss(severity)

        findings.append({
            "cve":         cve,
            "cvss":        cvss,
            "cwe":         cwe,
            "severity":    normalize_severity(severity),
            "host":        host_url,
            "port":        extract_port(host_url),
            "protocol":    "https" if "https" in host_url else "http",
            "service":     "Web Application",
            "description": description,
        })

    print(f"[Burp Parser] Extracted {len(findings)} findings from {file_path}")
    return findings


def extract_cwe(text):
    """Extracts first CWE-XXX pattern from a string."""
    if not text:
        return None
    match = re.search(r"CWE-\d+", text)
    return match.group(0) if match else None

def extract_cve(text):
    """Extracts first CVE-YYYY-NNNNN pattern from a string."""
    if not text:
        return None
    match = re.search(r"CVE-\d{4}-\d{4,7}", text)
    return match.group(0) if match else None

def clean_html(text):
    """Strip HTML tags and decode HTML entities."""
    text = html.unescape(text)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()

def normalize_severity(severity):
    mapping = {
        "high":     "High",
        "medium":   "Medium",
        "low":      "Low",
        "info":     "Info",
        "information": "Info",
        "critical": "Critical",
    }
    return mapping.get(severity.lower(), "Info")

def severity_to_cvss(severity):
    mapping = {"Critical": 9.5, "High": 7.5, "Medium": 5.0, "Low": 2.5, "Info": 0.0}
    return mapping.get(normalize_severity(severity), 0.0)

def extract_port(host_str):
    if ":" in host_str:
        parts = host_str.split(":")
        if len(parts) >= 3:
            port = parts[-1].replace("/", "").strip()
            if port.isdigit():
                return port
    return "443" if "https" in host_str else "80"

def _text(el, tag, default=None):
    child = el.find(tag)
    return child.text.strip() if (child is not None and child.text) else default