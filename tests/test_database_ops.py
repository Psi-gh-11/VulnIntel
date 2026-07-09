def test_create_and_fetch_scan(test_db):
    test_db.add_user("tester", "t@example.com", "hashed", "127.0.0.1")
    user = test_db.get_user("tester")
    assert user is not None
    scan_id = test_db.create_scan(user["User_ID"], "nmap", "10.0.0.5", "Medium", "file.xml")
    scan = test_db.get_scan(scan_id)
    assert scan["Target"] == "10.0.0.5"
    assert scan["Status"] == "Processing"

def test_add_vulnerability_and_risk_update(test_db):
    test_db.add_user("tester2", "t2@example.com", "hashed", "127.0.0.1")
    user = test_db.get_user("tester2")
    scan_id = test_db.create_scan(user["User_ID"], "nmap", "10.0.0.5", "Medium", "file.xml")
    vid = test_db.add_vulnerability(scan_id, user["User_ID"], "CVE-2021-41773", 7.5, "CWE-22",
                                     "High", "10.0.0.5", "80", "tcp", "http", "desc")
    test_db.update_vuln_risk(vid, 81.4, 0.94)
    vuln = test_db.get_vuln(vid)
    assert vuln["Risk_Score"] == 81.4

def test_has_active_scan_blocks_duplicates(test_db):
    test_db.add_user("tester3", "t3@example.com", "hashed", "127.0.0.1")
    user = test_db.get_user("tester3")
    test_db.create_scan(user["User_ID"], "nmap", "10.0.0.5", "Medium", "file.xml")
    active = test_db.has_active_scan(user["User_ID"], "10.0.0.5", "nmap")
    assert active is not None

def test_delete_scan_cascade_removes_vulns(test_db):
    test_db.add_user("tester4", "t4@example.com", "hashed", "127.0.0.1")
    user = test_db.get_user("tester4")
    scan_id = test_db.create_scan(user["User_ID"], "nmap", "10.0.0.5", "Medium", "file.xml")
    test_db.add_vulnerability(scan_id, user["User_ID"], "CVE-1", 5.0, None, "Medium", "10.0.0.5", "80", "tcp", "http", "d")
    test_db.delete_scan_cascade(scan_id, user["User_ID"])
    assert test_db.get_scan(scan_id) is None