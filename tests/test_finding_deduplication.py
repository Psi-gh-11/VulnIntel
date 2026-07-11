import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend")))

from parsers.normalizer import normalize
from backend.enrichment import calculate_risk, deduplicate_findings


class FindingDeduplicationTests(unittest.TestCase):
    def test_nmap_normalization_does_not_create_open_port_findings_for_vulns(self):
        with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as handle:
            handle.write("""<nmaprun><host><address addr=\"192.168.0.1\" addrtype=\"ipv4\"/><ports><port protocol=\"tcp\" portid=\"80\"><state state=\"open\"/><service name=\"http\" product=\"Apache\" version=\"2.4.49\"/><script id=\"vulners\" output=\"\"><table key=\"CVE-2021-41773\"><elem key=\"cvss\">9.8</elem><elem key=\"id\">CVE-2021-41773</elem></table></script></port></ports></host></nmaprun>""")
            temp_path = handle.name

        try:
            findings = normalize("nmap", temp_path)
        finally:
            os.remove(temp_path)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["cve"], "CVE-2021-41773")
        self.assertEqual(findings[0]["severity"], "Critical")

    def test_risk_formula_is_weighted_and_does_not_jump_to_100_for_kev(self):
        score, breakdown = calculate_risk(cvss=9.8, epss=0.91, kev_flag=True, criticality="High", confidence=0.85, exposure=0.8, asset_criticality=0.9, business_impact=0.8)
        self.assertLess(score, 100.0)
        self.assertGreater(score, 70.0)

    def test_deduplicate_findings_excludes_observations_and_duplicates(self):
        findings = [
            {"cve": "CVE-2024-0001", "cvss": 8.8, "cwe": "CWE-79", "severity": "High", "host": "10.0.0.1", "port": 80, "protocol": "tcp", "service": "http", "description": "Reflected XSS", "category": "vulnerability", "confidence": 0.9, "exposure": 0.8},
            {"cve": "CVE-2024-0001", "cvss": 8.8, "cwe": "CWE-79", "severity": "High", "host": "10.0.0.1", "port": 80, "protocol": "tcp", "service": "http", "description": "Reflected XSS", "category": "vulnerability", "confidence": 0.9, "exposure": 0.8},
            {"cve": "", "cvss": 0.0, "cwe": "", "severity": "Info", "host": "10.0.0.1", "port": 443, "protocol": "tcp", "service": "https", "description": "TLS cipher suite offered", "category": "observation", "confidence": 0.5, "exposure": 0.2},
        ]

        deduped = deduplicate_findings(findings)

        self.assertEqual(len(deduped), 1)
        self.assertEqual(deduped[0]["cve"], "CVE-2024-0001")
        self.assertEqual(deduped[0]["severity"], "High")


if __name__ == "__main__":
    unittest.main()
