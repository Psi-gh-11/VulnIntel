from backend.enrichment import calculate_risk, normalize_epss_value, normalize_asset_criticality

def test_normalize_epss_handles_percent_string():
    assert normalize_epss_value("50%") == 0.5

def test_normalize_epss_clamps_range():
    assert normalize_epss_value(-1) == 0.0
    assert normalize_epss_value(150) == 1.0

def test_risk_score_never_hits_hard_100():
    score, breakdown = calculate_risk(cvss=10.0, epss=1.0, kev_flag=True, criticality="Critical",
                                        confidence=1.0, exposure=1.0, asset_criticality=1.0, business_impact=1.0)
    assert score < 100.0
    assert score <= 99.5

def test_risk_score_differentiates_severity():
    low_score, _ = calculate_risk(cvss=2.0, epss=0.01, kev_flag=False, criticality="Low")
    high_score, _ = calculate_risk(cvss=9.8, epss=0.9, kev_flag=True, criticality="Critical")
    assert high_score > low_score

def test_risk_breakdown_keys_present():
    _, breakdown = calculate_risk(cvss=7.5, epss=0.3, kev_flag=False, criticality="Medium")
    assert set(breakdown.keys()) == {"CVSS","EPSS","KEV","Exploit_Availability","Confidence","Exposure","Asset_Criticality","Business_Impact"}

def test_asset_criticality_mapping():
    assert normalize_asset_criticality("Critical") == 0.95
    assert normalize_asset_criticality("unknown") == 0.5