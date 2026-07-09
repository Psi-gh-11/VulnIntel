from parsers.normalizer import normalize_severity, classify_finding_type, build_dedupe_key

def test_normalize_severity_maps_variants():
    assert normalize_severity("critical") == "Critical"
    assert normalize_severity("INFORMATIONAL") == "Info"
    assert normalize_severity("unknown_value") == "Info"
    assert normalize_severity(None) == "Info"

def test_classify_finding_type_with_cve():
    finding = {"cve": "CVE-2021-41773", "description": "", "service": ""}
    assert classify_finding_type(finding) == "vulnerability"

def test_classify_finding_type_config():
    finding = {"cve": None, "description": "weak cipher enabled on TLS", "service": ""}
    assert classify_finding_type(finding) == "configuration"

def test_dedupe_key_consistency():
    f1 = {"host": "10.0.0.5", "port": "80", "service": "http", "cve": "CVE-2021-41773", "category": "vulnerability", "description": "x"}
    f2 = dict(f1)
    assert build_dedupe_key(f1) == build_dedupe_key(f2)