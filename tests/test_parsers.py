from parsers.nmap_parser import parse_nmap, cvss_to_severity

def test_parse_nmap_extracts_cve(sample_nmap_xml):
    findings = parse_nmap(sample_nmap_xml)
    assert len(findings) >= 1
    assert findings[0]["cve"] == "CVE-2021-41773"
    assert findings[0]["host"] == "10.0.0.5"

def test_parse_nmap_handles_malformed_file(malformed_nmap_xml):
    findings = parse_nmap(malformed_nmap_xml)
    assert findings == []  # should fail gracefully, not crash

def test_cvss_to_severity_boundaries():
    assert cvss_to_severity(9.5) == "Critical"
    assert cvss_to_severity(7.0) == "High"
    assert cvss_to_severity(4.0) == "Medium"
    assert cvss_to_severity(0.1) == "Low"
    assert cvss_to_severity(0.0) == "Info"