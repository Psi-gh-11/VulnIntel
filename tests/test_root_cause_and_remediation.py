from services.root_cause_engine import classify_root_cause, ROOT_CAUSE_LABELS

def test_classify_weak_tls():
    finding = {"Description": "TLSv1.0 protocol enabled on this host", "CWE": ""}
    assert classify_root_cause(finding) == "weak_tls"

def test_classify_injection():
    finding = {"Description": "SQL injection vulnerability found in parameter", "CWE": "CWE-89"}
    assert classify_root_cause(finding) == "injection_flaw"

def test_classify_fallback_other():
    finding = {"Description": "completely unrelated text with no keywords", "CWE": ""}
    assert classify_root_cause(finding) == "other"

def test_all_labels_have_mapping():
    from services.root_cause_engine import ROOT_CAUSE_RULES
    for cause_id, _ in ROOT_CAUSE_RULES:
        assert cause_id in ROOT_CAUSE_LABELS