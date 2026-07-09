from services.confidence_engine import score_finding_confidence

def test_confidence_high_with_cve_and_kev(monkeypatch):
    import services.confidence_engine as ce
    monkeypatch.setattr(ce, "lookup_nvd_local", lambda cve: {"CVE": cve})
    monkeypatch.setattr(ce, "lookup_kev_local", lambda cve: {"CVE": cve})
    monkeypatch.setattr(ce, "lookup_epss_local", lambda cve: 0.5)
    finding = {"cve": "CVE-2021-41773", "cvss": 9.8, "description": "RCE", "service": "http"}
    result = score_finding_confidence(finding)
    assert result["level"] == "High"
    assert result["score_percent"] > 70

def test_confidence_low_for_banner_only(monkeypatch):
    import services.confidence_engine as ce
    monkeypatch.setattr(ce, "lookup_nvd_local", lambda cve: None)
    monkeypatch.setattr(ce, "lookup_kev_local", lambda cve: None)
    monkeypatch.setattr(ce, "lookup_epss_local", lambda cve: 0.0)
    finding = {"cve": "", "cvss": 0, "description": "server banner disclosed apache version", "service": "http"}
    result = score_finding_confidence(finding)
    assert result["level"] == "Low"
    assert "manual verification" in result["explanation"]