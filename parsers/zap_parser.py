import xml.etree.ElementTree as ET
import json

def parse_zap(file_path):
    """
    Parses OWASP ZAP output — supports both XML and JSON export formats.

    ZAP XML structure:
    <OWASPZAPReport>
      <site name="http://target.com">
        <alerts>
          <alertitem>
            <pluginid>10038</pluginid>
            <alert>Content Security Policy Header Not Set</alert>
            <name>Content Security Policy Header Not Set</name>
            <riskcode>2</riskcode>       <!-- 0=Info 1=Low 2=Med 3=High -->
            <confidence>3</confidence>
            <riskdesc>Medium (High)</riskdesc>
            <desc>...</desc>
            <solution>...</solution>
            <cweid>693</cweid>
            <wascid>15</wascid>
            <sourceid>3</sourceid>
            <instances>
              <instance>
                <uri>http://target.com/page</uri>
                <method>GET</method>
              </instance>
            </instances>
          </alertitem>
        </alerts>
      </site>
    </OWASPZAPReport>
    """
    findings = []

    # Detect format
    if file_path.endswith(".json"):
        findings = _parse_zap_json(file_path)
    else:
        findings = _parse_zap_xml(file_path)

    print(f"[ZAP Parser] Extracted {len(findings)} findings from {file_path}")
    return findings


def _parse_zap_xml(file_path):
    findings = []
    try:
        tree = ET.parse(file_path)
        root = tree.getroot()
    except ET.ParseError as e:
        print(f"[ZAP Parser] XML parse error: {e}")
        return findings

    for site in root.findall("site"):
        host = site.get("name", "Unknown")

        alerts_el = site.find("alerts")
        if alerts_el is None:
            continue

        for alert in alerts_el.findall("alertitem"):
            name     = _text(alert, "alert") or _text(alert, "name") or "Unknown"
            desc     = _text(alert, "desc", "")
            solution = _text(alert, "solution", "")
            risk_code= int(_text(alert, "riskcode") or 0)
            cwe_raw  = _text(alert, "cweid")
            cwe      = f"CWE-{cwe_raw}" if cwe_raw else None
            severity = riskcode_to_severity(risk_code)
            cvss     = severity_to_cvss(severity)

            # Get first instance URI
            instance = alert.find("instances/instance")
            uri = instance.find("uri").text if (
                instance is not None and instance.find("uri") is not None
            ) else host

            findings.append({
                "cve":         None,   # ZAP doesn't map to CVEs directly
                "cvss":        cvss,
                "cwe":         cwe,
                "severity":    severity,
                "host":        host,
                "port":        extract_port(host),
                "protocol":    "http" if "https" not in host else "https",
                "service":     "Web Application",
                "description": f"{name} — {desc[:300]}".strip(),
            })

    return findings


def _parse_zap_json(file_path):
    findings = []
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        print(f"[ZAP Parser] JSON parse error: {e}")
        return findings

    sites = data.get("site", [])
    if isinstance(sites, dict):
        sites = [sites]

    for site in sites:
        host   = site.get("@name", "Unknown")
        alerts = site.get("alerts", {}).get("alertitem", [])
        if isinstance(alerts, dict):
            alerts = [alerts]

        for alert in alerts:
            name      = alert.get("alert") or alert.get("name", "Unknown")
            desc      = alert.get("desc", "")
            risk_code = int(alert.get("riskcode", 0))
            cwe_raw   = alert.get("cweid")
            cwe       = f"CWE-{cwe_raw}" if cwe_raw else None
            severity  = riskcode_to_severity(risk_code)
            cvss      = severity_to_cvss(severity)

            findings.append({
                "cve":         None,
                "cvss":        cvss,
                "cwe":         cwe,
                "severity":    severity,
                "host":        host,
                "port":        extract_port(host),
                "protocol":    "https" if "https" in host else "http",
                "service":     "Web Application",
                "description": f"{name} — {desc[:300]}".strip(),
            })

    return findings


def riskcode_to_severity(code):
    mapping = {0: "Info", 1: "Low", 2: "Medium", 3: "High"}
    return mapping.get(code, "Info")

def severity_to_cvss(severity):
    mapping = {"Critical": 9.5, "High": 7.5, "Medium": 5.0, "Low": 2.5, "Info": 0.0}
    return mapping.get(severity, 0.0)

def extract_port(host_str):
    """Extract port from URL string like http://target.com:8080"""
    if ":" in host_str:
        parts = host_str.split(":")
        if len(parts) >= 3:
            port = parts[-1].replace("/", "").strip()
            if port.isdigit():
                return port
    return "80" if "https" not in host_str else "443"

def _text(el, tag, default=None):
    child = el.find(tag)
    return child.text.strip() if (child is not None and child.text) else default