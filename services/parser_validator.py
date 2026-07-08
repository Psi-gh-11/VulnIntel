"""
Parser Verification Framework — validates raw scan files BEFORE and AFTER
parsing, so the pipeline never silently drops data without telling the analyst.
"""
import xml.etree.ElementTree as ET
import json

class ParserVerificationReport:
    def __init__(self, tool):
        self.tool = tool
        self.hosts_detected = 0
        self.hosts_parsed = 0
        self.services_detected = 0
        self.services_parsed = 0
        self.vulns_extracted = 0
        self.malformed_entries = 0
        self.duplicates_removed = 0
        self.unsupported_tags = []
        self.warnings = []
        self.errors = []

    def add_warning(self, msg):
        self.warnings.append(msg)

    def add_error(self, msg):
        self.errors.append(msg)

    def confidence_percentage(self):
        if self.hosts_detected == 0:
            return 0.0
        host_ratio = self.hosts_parsed / max(1, self.hosts_detected)
        service_ratio = (self.services_parsed / self.services_detected) if self.services_detected else 1.0
        penalty = min(0.3, len(self.errors) * 0.1 + len(self.unsupported_tags) * 0.02)
        score = ((host_ratio * 0.5) + (service_ratio * 0.5)) * 100
        return round(max(0.0, score - (penalty * 100)), 1)

    def completion_percentage(self):
        if self.hosts_detected == 0:
            return 0.0
        return round((self.hosts_parsed / self.hosts_detected) * 100, 1)

    def risk_flags(self):
        flags = []
        if self.confidence_percentage() < 70:
            flags.append("Low parser confidence — manual review recommended.")
        if self.malformed_entries > 0:
            flags.append(f"{self.malformed_entries} malformed entries were skipped.")
        if self.unsupported_tags:
            flags.append(f"{len(self.unsupported_tags)} unsupported tags encountered — some data may be missing.")
        if self.hosts_parsed < self.hosts_detected:
            flags.append(f"{self.hosts_detected - self.hosts_parsed} host(s) detected but not fully parsed.")
        return flags

    def to_dict(self):
        return {
            "tool": self.tool,
            "hosts_detected": self.hosts_detected,
            "hosts_parsed": self.hosts_parsed,
            "services_detected": self.services_detected,
            "services_parsed": self.services_parsed,
            "vulns_extracted": self.vulns_extracted,
            "malformed_entries": self.malformed_entries,
            "duplicates_removed": self.duplicates_removed,
            "unsupported_tags": self.unsupported_tags,
            "warnings": self.warnings,
            "errors": self.errors,
            "confidence_percentage": self.confidence_percentage(),
            "completion_percentage": self.completion_percentage(),
            "risk_flags": self.risk_flags(),
        }


def validate_nmap_structure(file_path, report):
    KNOWN_TAGS = {"nmaprun", "scaninfo", "verbose", "debugging", "host", "status", "address",
                  "hostnames", "hostname", "ports", "port", "state", "service", "script",
                  "table", "elem", "os", "portused", "osmatch", "osclass", "uptime",
                  "distance", "tcpsequence", "ipidsequence", "times", "runstats", "finished", "hosts"}
    try:
        tree = ET.parse(file_path)
        root = tree.getroot()
    except ET.ParseError as e:
        report.add_error(f"XML parse error: {e}")
        return report

    seen_hosts = set()
    for host in root.findall("host"):
        addr = host.find("address")
        ip = addr.get("addr") if addr is not None else None
        if not ip:
            report.malformed_entries += 1
            report.add_warning("Host entry missing address attribute — skipped.")
            continue
        report.hosts_detected += 1
        if ip in seen_hosts:
            report.duplicates_removed += 1
        else:
            seen_hosts.add(ip)
            report.hosts_parsed += 1

        ports_el = host.find("ports")
        if ports_el is None:
            report.add_warning(f"Host {ip} has no <ports> block.")
            continue
        seen_ports = set()
        for port in ports_el.findall("port"):
            portid = port.get("portid")
            if not portid:
                report.malformed_entries += 1
                continue
            report.services_detected += 1
            key = (ip, portid)
            if key in seen_ports:
                report.duplicates_removed += 1
            else:
                seen_ports.add(key)
                if port.find("service") is not None:
                    report.services_parsed += 1
                else:
                    report.add_warning(f"Port {portid} on {ip} has no service fingerprint.")

    for elem in root.iter():
        tag = elem.tag.lower()
        if tag not in KNOWN_TAGS and tag not in report.unsupported_tags:
            report.unsupported_tags.append(tag)

    return report


def validate_json_structure(file_path, report, required_keys):
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as e:
        report.add_error(f"JSON parse error: {e}")
        return report
    except Exception as e:
        report.add_error(f"Could not read file: {e}")
        return report

    missing = [k for k in required_keys if k not in json.dumps(data)]
    if missing:
        report.add_warning(f"Expected keys not found in JSON: {missing}")
    return report


def run_verification(tool, file_path):
    """Entry point — called before normalization in the pipeline."""
    report = ParserVerificationReport(tool)
    try:
        if tool == "nmap":
            validate_nmap_structure(file_path, report)
        elif file_path.endswith(".json"):
            required = {"zap": ["alertitem"], "burp": ["issue", "severity"]}.get(tool, [])
            validate_json_structure(file_path, report, required)
        else:
            # Generic XML sanity check for zap/burp/other XML exports
            try:
                ET.parse(file_path)
            except ET.ParseError as e:
                report.add_error(f"XML parse error: {e}")
    except Exception as e:
        report.add_error(f"Verification pipeline error: {e}")
    return report