import xml.etree.ElementTree as ET

def parse_nmap(file_path):
    """
    Parses Nmap XML output.
    Returns a list of normalized finding dicts.

    How Nmap XML is structured:
    <nmaprun>
      <host>
        <address addr="192.168.1.1"/>
        <ports>
          <port protocol="tcp" portid="80">
            <state state="open"/>
            <service name="http" product="Apache" version="2.4.49"/>
            <script id="vulners" output="...">
              <table key="CVE-2021-41773">
                <elem key="cvss">9.8</elem>
                <elem key="id">CVE-2021-41773</elem>
              </table>
            </script>
          </port>
        </ports>
      </host>
    </nmaprun>
    """
    findings = []

    try:
        tree = ET.parse(file_path)
        root = tree.getroot()
    except ET.ParseError as e:
        print(f"[Nmap Parser] XML parse error: {e}")
        return findings

    for host in root.findall("host"):
        # Get IP address
        addr_el = host.find("address[@addrtype='ipv4']")
        if addr_el is None:
            addr_el = host.find("address")
        host_ip = addr_el.get("addr", "Unknown") if addr_el is not None else "Unknown"

        ports_el = host.find("ports")
        if ports_el is None:
            continue

        for port in ports_el.findall("port"):
            port_id  = port.get("portid", "")
            protocol = port.get("protocol", "tcp")

            state_el = port.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue  # skip closed/filtered ports

            service_el  = port.find("service")
            service_name= ""
            if service_el is not None:
                product = service_el.get("product", "")
                version = service_el.get("version", "")
                name    = service_el.get("name", "")
                service_name = f"{name} {product} {version}".strip()

            # Catch config-level risks that don't come with a CVE
            findings.extend(detect_config_findings(port, host_ip, service_name, protocol))

            # Try to extract CVEs from script output (vulners NSE script)
            for script in port.findall("script"):
                script_id = script.get("id", "")
                if script_id not in ("vulners", "vulscan"):
                    continue

                for table in script.findall("table"):
                    cve = table.get("key", "")
                    if not cve.startswith("CVE-"):
                        continue

                    cvss_el = table.find("elem[@key='cvss']")
                    cvss    = float(cvss_el.text) if cvss_el is not None else 0.0
                    severity= cvss_to_severity(cvss)

                    findings.append({
                        "cve":         cve,
                        "cvss":        cvss,
                        "cwe":         None,      # Nmap doesn't give CWE
                        "severity":    severity,
                        "host":        host_ip,
                        "port":        port_id,
                        "protocol":    protocol,
                        "service":     service_name,
                        "description": f"Vulnerability detected on {service_name} "
                                       f"at {host_ip}:{port_id}/{protocol}",
                    })

            # Skip open-port noise unless a scan explicitly reports a meaningful issue.
            # These are observations rather than vulnerabilities and should not inflate counts.
            if not any(f.get("cve") for f in findings if f.get("host") == host_ip and f.get("port") == port_id):
                continue

    print(f"[Nmap Parser] Extracted {len(findings)} findings from {file_path}")
    return findings


def cvss_to_severity(score):
    if score >= 9.0: return "Critical"
    if score >= 7.0: return "High"
    if score >= 4.0: return "Medium"
    if score > 0.0:  return "Low"
    return "Info"

CONFIG_RULES = [
    # (script_id_prefix, keyword_in_output, severity, cvss, short_desc)
    ("ssl-enum-ciphers", "TLSv1.0", "Medium", 5.3, "Deprecated TLSv1.0 protocol enabled — vulnerable to BEAST/POODLE-class attacks."),
    ("smb-security-mode", "disabled", "High", 7.1, "SMB message signing disabled — exposes host to relay attacks (e.g. NTLM relay)."),
    ("smb2-security-mode", "not required", "High", 7.1, "SMBv2 signing not required — same relay-attack exposure as SMBv1."),
    ("redis-info", "disabled", "Critical", 9.1, "Redis running with authentication disabled — full unauthenticated data access and potential RCE via config abuse."),
    ("mysql-info", "5.7", "Medium", 5.9, "MySQL 5.7 detected — end-of-life since Oct 2023, no further security patches."),
]

def detect_config_findings(port, host_ip, service_name, protocol):
    """Catches risky configs that vulners/vulscan don't flag with a CVE."""
    findings = []
    for script in port.findall("script"):
        script_id = script.get("id", "")
        script_text = ET.tostring(script, encoding="unicode").lower()
        for rule_prefix, keyword, severity, cvss, desc in CONFIG_RULES:
            if rule_prefix in script_id and keyword.lower() in script_text:
                findings.append({
                    "cve": None,
                    "cvss": cvss,
                    "cwe": None,
                    "severity": severity,
                    "host": host_ip,
                    "port": port.get("portid", ""),
                    "protocol": protocol,
                    "service": service_name,
                    "description": f"{desc} (detected via {script_id} on {service_name})",
                })
    return findings