import pytest
import tempfile, os, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

@pytest.fixture
def sample_nmap_xml(tmp_path):
    content = """<?xml version="1.0"?>
<nmaprun args="nmap -sV -sC -p- target">
<host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="80">
<state state="open"/><service name="http" product="Apache httpd" version="2.4.49"/>
<script id="vulners"><table key="CVE-2021-41773"><elem key="cvss">7.5</elem></table></script>
</port></ports></host></nmaprun>"""
    p = tmp_path / "test_nmap.xml"
    p.write_text(content)
    return str(p)

@pytest.fixture
def malformed_nmap_xml(tmp_path):
    p = tmp_path / "bad.xml"
    p.write_text("<nmaprun><host><ports><port></ports></host>")  # broken/unclosed
    return str(p)

@pytest.fixture
def sample_finding():
    return {
        "cve": "CVE-2021-41773", "cvss": 7.5, "cwe": "CWE-22", "severity": "High",
        "host": "10.0.0.5", "port": "80", "protocol": "tcp",
        "service": "Apache httpd 2.4.49", "description": "Path traversal vulnerability detected",
        "category": "vulnerability", "confidence": 0.9, "exposure": 0.8,
    }

@pytest.fixture
def test_db(tmp_path, monkeypatch):
    """Isolated SQLite DB per test — never touches your real VulnIntelDB.db"""
    import backend.database as database
    test_db_path = str(tmp_path / "test.db")
    monkeypatch.setattr(database, "DB_NAME", test_db_path)
    database.init_db()
    return database