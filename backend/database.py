import sqlite3
from datetime import datetime

from flask import jsonify

DB_NAME = "VulnIntelDB.db"

def get_conn():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn

# ── INITIALISE ALL TABLES ──────────────────────────────────────────────────────

def init_db():
    conn = get_conn()
    c = conn.cursor()

    c.execute("""
    CREATE TABLE IF NOT EXISTS Users (
        User_ID       INTEGER PRIMARY KEY AUTOINCREMENT,
        User_Name     TEXT    NOT NULL UNIQUE,
        User_Email    TEXT    NOT NULL UNIQUE,
        User_Password TEXT    NOT NULL,
        IP_Address    TEXT,
        Created_At    TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        Modified_At   TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )""")

    c.execute("""
    CREATE TABLE IF NOT EXISTS Scans (
        Scan_ID        INTEGER PRIMARY KEY AUTOINCREMENT,
        User_ID        INTEGER NOT NULL,
        Tool           TEXT    NOT NULL,
        Target         TEXT    NOT NULL,
        Criticality    TEXT    NOT NULL DEFAULT 'Medium',
        File_Name      TEXT,
        Status         TEXT    NOT NULL DEFAULT 'Pending',
        Vuln_Count     INTEGER DEFAULT 0,
        Critical_Count INTEGER DEFAULT 0,
        High_Count     INTEGER DEFAULT 0,
        Medium_Count   INTEGER DEFAULT 0,
        Low_Count      INTEGER DEFAULT 0,
        Scanned_At     TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (User_ID) REFERENCES Users(User_ID)
    )""")

    c.execute("""
    CREATE TABLE IF NOT EXISTS Vulnerabilities (
        Vuln_ID     INTEGER PRIMARY KEY AUTOINCREMENT,
        Scan_ID     INTEGER NOT NULL,
        User_ID     INTEGER NOT NULL,
        CVE         TEXT,
        CVSS        REAL    DEFAULT 0.0,
        EPSS        REAL    DEFAULT 0.0,
        CWE         TEXT,
        Severity    TEXT,
        Host        TEXT,
        Port        TEXT,
        Protocol    TEXT,
        Service     TEXT,
        Description TEXT,
        Category    TEXT    DEFAULT 'vulnerability',
        Confidence  REAL    DEFAULT 0.5,
        Exposure    REAL    DEFAULT 0.5,
        Risk_Score  REAL    DEFAULT 0.0,
        Status      TEXT    DEFAULT 'Open',
        Created_At  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (Scan_ID)  REFERENCES Scans(Scan_ID),
        FOREIGN KEY (User_ID)  REFERENCES Users(User_ID)
    )""")

    c.execute("""
    CREATE TABLE IF NOT EXISTS Enrichment (
        Enrich_ID       INTEGER PRIMARY KEY AUTOINCREMENT,
        Vuln_ID         INTEGER NOT NULL UNIQUE,
        NVD_Description TEXT,
        NVD_References  TEXT,
        EPSS_Score      REAL    DEFAULT 0.0,
        KEV_Flag        INTEGER DEFAULT 0,
        LLM_Summary     TEXT,
        LLM_Remediation TEXT,
        Enriched_At     TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (Vuln_ID) REFERENCES Vulnerabilities(Vuln_ID)
    )""")

    c.execute("""
    CREATE TABLE IF NOT EXISTS Reports (
        Report_ID    INTEGER PRIMARY KEY AUTOINCREMENT,
        User_ID      INTEGER NOT NULL,
        Scan_ID      INTEGER NOT NULL,
        Title        TEXT,
        Format       TEXT    DEFAULT 'PDF',
        Report_Path  TEXT,
        Generated_At TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (User_ID)  REFERENCES Users(User_ID),
        FOREIGN KEY (Scan_ID)  REFERENCES Scans(Scan_ID)
    )""")

    c.execute("""
    CREATE TABLE IF NOT EXISTS ActivityLogs (
        Log_ID     INTEGER PRIMARY KEY AUTOINCREMENT,
        User_ID    INTEGER NOT NULL,
        Action     TEXT    NOT NULL,
        Detail     TEXT,
        Logged_At  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (User_ID) REFERENCES Users(User_ID)
    )""")
 
    c.execute("""
    CREATE TABLE IF NOT EXISTS OTPStore (
        OTP_ID      INTEGER PRIMARY KEY AUTOINCREMENT,
        User_ID     INTEGER NOT NULL,
        OTP_Code    TEXT    NOT NULL,
        Purpose     TEXT    NOT NULL,
        Expires_At  TIMESTAMP NOT NULL,
        Used        INTEGER DEFAULT 0,
        Created_At  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )""")
 
    c.execute("""
    CREATE TABLE IF NOT EXISTS UserSettings (
        Setting_ID      INTEGER PRIMARY KEY AUTOINCREMENT,
        User_ID         INTEGER NOT NULL UNIQUE,
        Recovery_Email  TEXT,
        Monthly_Digest  INTEGER DEFAULT 0,
        Ollama_Model    TEXT    DEFAULT 'mistral',
        Ollama_URL      TEXT    DEFAULT 'http://localhost:11434/api/generate',
        FOREIGN KEY (User_ID) REFERENCES Users(User_ID)
    )""")

    c.execute("""
    CREATE TABLE IF NOT EXISTS VulnHistory (
        History_ID INTEGER PRIMARY KEY AUTOINCREMENT,
        User_ID INTEGER, Fingerprint TEXT, CVE TEXT, Host TEXT,
        First_Seen TEXT DEFAULT CURRENT_TIMESTAMP, Last_Seen TEXT,
        Status TEXT DEFAULT 'Open', Recurrence_Count INTEGER DEFAULT 1,
        Resolved_At TEXT
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS VulnNotes (
        Note_ID INTEGER PRIMARY KEY AUTOINCREMENT,
        Vuln_ID INTEGER NOT NULL UNIQUE,
        User_ID INTEGER NOT NULL,
        Note_Text TEXT,
        Updated_At TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS ParserVerification (
        Verify_ID INTEGER PRIMARY KEY AUTOINCREMENT,
        Scan_ID INTEGER NOT NULL UNIQUE,
        Report_JSON TEXT,
        Created_At TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (Scan_ID) REFERENCES Scans(Scan_ID)
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS ThreatIntelPackage (
        Package_ID INTEGER PRIMARY KEY AUTOINCREMENT,
        Version TEXT, Imported_At TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        Sources TEXT, Record_Count INTEGER, Checksum TEXT, Active INTEGER DEFAULT 1
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS NVDLocal (
        CVE TEXT PRIMARY KEY, Description TEXT, References_Text TEXT,
        CVSS REAL, CWE TEXT, Published TEXT
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS EPSSLocal (
        CVE TEXT PRIMARY KEY, EPSS_Score REAL, Percentile REAL, Updated_At TEXT
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS KEVLocal (
        CVE TEXT PRIMARY KEY, Vendor TEXT, Product TEXT, Date_Added TEXT, Notes TEXT
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS CWELocal (
        CWE_ID TEXT PRIMARY KEY, Name TEXT, Description TEXT, Remediation TEXT
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS AttackMapping (
        CWE_ID TEXT, Technique_ID TEXT, Technique_Name TEXT, CAPEC_ID TEXT, CAPEC_Name TEXT
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS ScanCompleteness (
        Completeness_ID INTEGER PRIMARY KEY AUTOINCREMENT,
        Scan_ID INTEGER NOT NULL UNIQUE,
        Report_JSON TEXT,
        Created_At TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (Scan_ID) REFERENCES Scans(Scan_ID)
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS ScanComparisons (
        Comparison_ID INTEGER PRIMARY KEY AUTOINCREMENT,
        User_ID INTEGER, Current_Scan_ID INTEGER, Previous_Scan_ID INTEGER,
        Fixed_Count INTEGER, New_Count INTEGER, Risk_Delta REAL,
        Compared_At TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )""")

    _ensure_column(conn, "Vulnerabilities", "Category", "TEXT DEFAULT 'vulnerability'")
    _ensure_column(conn, "Vulnerabilities", "Confidence", "REAL DEFAULT 0.5")
    _ensure_column(conn, "Vulnerabilities", "Exposure", "REAL DEFAULT 0.5")
    _ensure_column(conn, "Vulnerabilities", "Risk_Breakdown", "TEXT")
    _ensure_column(conn, "Scans", "Stage", "TEXT DEFAULT 'Queued'")
    c.execute("""CREATE TABLE IF NOT EXISTS CVECache (
        CVE TEXT PRIMARY KEY, NVD_Desc TEXT, NVD_Refs TEXT,
        EPSS REAL, Cached_At TEXT DEFAULT CURRENT_TIMESTAMP
    )""")
    _ensure_column(conn, "ThreatIntelPackage", "Package_Name", "TEXT")
    _ensure_column(conn, "ThreatIntelPackage", "Created_Date", "TEXT")
    _ensure_column(conn, "ThreatIntelPackage", "Supported_Version", "TEXT")
    _ensure_column(conn, "ThreatIntelPackage", "Signature_Verified", "INTEGER DEFAULT 0")
    _ensure_column(conn, "ThreatIntelPackage", "SHA256_Verified", "INTEGER DEFAULT 0")
    _ensure_column(conn, "ThreatIntelPackage", "Generated_By", "TEXT")
    _ensure_column(conn, "ThreatIntelPackage", "Datasets_JSON", "TEXT")
    _ensure_column(conn, "ThreatIntelPackage", "Build_Number", "TEXT")
    _ensure_column(conn, "ThreatIntelPackage", "Package_Hash", "TEXT")
    c.execute("""CREATE TABLE IF NOT EXISTS ImportHistory (
        Import_ID INTEGER PRIMARY KEY AUTOINCREMENT,
        User_ID INTEGER, Package_Name TEXT, Version TEXT,
        Datasets_Imported TEXT, Records_Imported INTEGER, Records_Skipped INTEGER,
        Warnings TEXT, Errors TEXT, Imported_At TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )""")
    _ensure_column(conn, "Vulnerabilities", "Confidence_Breakdown", "TEXT")
    _ensure_column(conn, "Vulnerabilities", "Canonical_Product", "TEXT")
    _ensure_column(conn, "Vulnerabilities", "Canonical_Version", "TEXT")
    _ensure_column(conn, "Vulnerabilities", "Canonical_Protocol", "TEXT")

    conn.commit()
    conn.close()


def _ensure_column(conn, table, column, definition):
    try:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
    except sqlite3.OperationalError:
        pass

# ── USERS ──────────────────────────────────────────────────────────────────────

def add_user(username, email, password, ip_address):
    conn = get_conn()
    conn.execute(
        "INSERT INTO Users(User_Name, User_Email, User_Password, IP_Address) VALUES(?,?,?,?)",
        (username, email, password, ip_address)
    )
    conn.commit()
    conn.close()

def get_user(username):
    conn = get_conn()
    row = conn.execute(
        "SELECT * FROM Users WHERE User_Name = ?", (username,)
    ).fetchone()
    conn.close()
    return row

def get_email(email):
    conn = get_conn()
    row = conn.execute(
        "SELECT User_Email FROM Users WHERE User_Email = ?", (email,)
    ).fetchone()
    conn.close()
    return row

# ── SCANS ──────────────────────────────────────────────────────────────────────

def create_scan(user_id, tool, target, criticality, file_name):
    conn = get_conn()
    c = conn.cursor()
    c.execute(
        """INSERT INTO Scans(User_ID, Tool, Target, Criticality, File_Name, Status)
           VALUES(?,?,?,?,?,'Processing')""",
        (user_id, tool, target, criticality, file_name)
    )
    scan_id = c.lastrowid
    conn.commit()
    conn.close()
    return scan_id

def has_active_scan(user_id, target, tool, window_minutes=10):
    """Blocks duplicate uploads: True if user already has a Processing/queued
    scan for this exact target+tool started within the last `window_minutes`."""
    conn = get_conn()
    row = conn.execute(
        """SELECT Scan_ID FROM Scans
           WHERE User_ID=? AND Target=? AND Tool=? AND Status='Processing'
           AND Scanned_At >= datetime('now', ?)
           LIMIT 1""",
        (user_id, target, tool, f"-{window_minutes} minutes")
    ).fetchone()
    conn.close()
    return row["Scan_ID"] if row else None

def update_scan_status(scan_id, status):
    conn = get_conn()
    conn.execute(
        "UPDATE Scans SET Status=? WHERE Scan_ID=?", (status, scan_id)
    )
    conn.commit()
    conn.close()


def mark_stuck_scans_failed():
    conn = get_conn()
    conn.execute("""
        UPDATE Scans
        SET Status='Failed'
        WHERE Status='Processing'
          AND datetime(Scanned_At) <= datetime('now', '-10 minutes')
    """)
    conn.commit()
    conn.close()


def update_scan_counts(scan_id, total, critical, high, medium, low):
    conn = get_conn()
    conn.execute(
        """UPDATE Scans
           SET Vuln_Count=?, Critical_Count=?, High_Count=?,
               Medium_Count=?, Low_Count=?
           WHERE Scan_ID=?""",
        (total, critical, high, medium, low, scan_id)
    )
    conn.commit()
    conn.close()

def get_scan(scan_id):
    conn = get_conn()
    row = conn.execute(
        "SELECT * FROM Scans WHERE Scan_ID=?", (scan_id,)
    ).fetchone()
    conn.close()
    return row

def get_scans_by_user(user_id):
    conn = get_conn()
    rows = conn.execute(
        "SELECT * FROM Scans WHERE User_ID=? ORDER BY Scanned_At DESC",
        (user_id,)
    ).fetchall()
    conn.close()
    return rows

def get_latest_scan(user_id):
    conn = get_conn()
    row = conn.execute(
        "SELECT * FROM Scans WHERE User_ID=? ORDER BY Scanned_At DESC LIMIT 1",
        (user_id,)
    ).fetchone()
    conn.close()
    return row

# ── VULNERABILITIES ────────────────────────────────────────────────────────────

def add_vulnerability(scan_id, user_id, cve, cvss, cwe, severity,
                      host, port, protocol, service, description,
                      category='vulnerability', confidence=0.5, exposure=0.5,
                      canonical_product=None, canonical_version=None, canonical_protocol=None):
    conn = get_conn()
    c = conn.cursor()
    c.execute(
        """INSERT INTO Vulnerabilities
           (Scan_ID, User_ID, CVE, CVSS, CWE, Severity,
            Host, Port, Protocol, Service, Description, Category, Confidence, Exposure,
            Canonical_Product, Canonical_Version, Canonical_Protocol)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (scan_id, user_id, cve, cvss, cwe, severity,
         host, port, protocol, service, description,
         category, confidence, exposure,
         canonical_product, canonical_version, canonical_protocol)
    )
    vuln_id = c.lastrowid
    conn.commit()
    conn.close()
    return vuln_id

def get_vulns_by_scan(scan_id):
    conn = get_conn()
    rows = conn.execute(
        "SELECT * FROM Vulnerabilities WHERE Scan_ID=? ORDER BY Risk_Score DESC",
        (scan_id,)
    ).fetchall()
    conn.close()
    return rows

def get_vulns_by_user(user_id):
    conn = get_conn()
    rows = conn.execute(
        "SELECT * FROM Vulnerabilities WHERE User_ID=? ORDER BY Risk_Score DESC",
        (user_id,)
    ).fetchall()
    conn.close()
    return rows

def get_vuln(vuln_id):
    conn = get_conn()
    row = conn.execute(
        "SELECT * FROM Vulnerabilities WHERE Vuln_ID=?", (vuln_id,)
    ).fetchone()
    conn.close()
    return row

def update_vuln_risk(vuln_id, risk_score, epss):
    conn = get_conn()
    conn.execute(
        "UPDATE Vulnerabilities SET Risk_Score=?, EPSS=? WHERE Vuln_ID=?",
        (risk_score, epss, vuln_id)
    )
    conn.commit()
    conn.close()

def update_vuln_risk_breakdown(vuln_id, breakdown_json):
    conn = get_conn()
    conn.execute(
        "UPDATE Vulnerabilities SET Risk_Breakdown=? WHERE Vuln_ID=?",
        (breakdown_json, vuln_id)
    )
    conn.commit()
    conn.close()

def update_vuln_status(vuln_id, status):
    conn = get_conn()
    conn.execute(
        "UPDATE Vulnerabilities SET Status=? WHERE Vuln_ID=?",
        (status, vuln_id)
    )
    conn.commit()
    conn.close()

# ── ENRICHMENT ─────────────────────────────────────────────────────────────────

def add_enrichment(vuln_id, nvd_desc, nvd_refs, epss_score,
                   kev_flag, llm_summary, llm_remediation):
    conn = get_conn()
    conn.execute(
        """INSERT OR REPLACE INTO Enrichment
           (Vuln_ID, NVD_Description, NVD_References, EPSS_Score,
            KEV_Flag, LLM_Summary, LLM_Remediation)
           VALUES(?,?,?,?,?,?,?)""",
        (vuln_id, nvd_desc, nvd_refs, epss_score,
         kev_flag, llm_summary, llm_remediation)
    )
    conn.commit()
    conn.close()

def get_enrichment(vuln_id):
    conn = get_conn()
    row = conn.execute(
        "SELECT * FROM Enrichment WHERE Vuln_ID=?", (vuln_id,)
    ).fetchone()
    conn.close()
    return row

def get_enrichments_by_scan(scan_id):
    conn = get_conn()
    rows = conn.execute(
        """SELECT e.*, v.CVE, v.CVSS, v.Severity, v.Host, v.Risk_Score
           FROM Enrichment e
           JOIN Vulnerabilities v ON e.Vuln_ID = v.Vuln_ID
           WHERE v.Scan_ID = ?
           ORDER BY v.Risk_Score DESC""",
        (scan_id,)
    ).fetchall()
    conn.close()
    return rows

def update_enrichment_llm(vuln_id, llm_summary, llm_remediation):
    conn = get_conn()
    conn.execute(
        """UPDATE Enrichment
           SET LLM_Summary=?, LLM_Remediation=?
           WHERE Vuln_ID=?""",
        (llm_summary, llm_remediation, vuln_id)
    )
    conn.commit()
    conn.close()

# ── REPORTS ────────────────────────────────────────────────────────────────────

def create_report(user_id, scan_id, title, fmt, path):
    conn = get_conn()
    c = conn.cursor()
    c.execute(
        """INSERT INTO Reports(User_ID, Scan_ID, Title, Format, Report_Path)
           VALUES(?,?,?,?,?)""",
        (user_id, scan_id, title, fmt, path)
    )
    report_id = c.lastrowid
    conn.commit()
    conn.close()
    return report_id

def get_reports_by_user(user_id):
    conn = get_conn()
    rows = conn.execute(
        """SELECT r.*, s.Target, s.Tool
           FROM Reports r
           JOIN Scans s ON r.Scan_ID = s.Scan_ID
           WHERE r.User_ID=?
           ORDER BY r.Generated_At DESC""",
        (user_id,)
    ).fetchall()
    conn.close()
    return rows

def count_reports_by_user(user_id):
    conn = get_conn()
    count = conn.execute(
        "SELECT COUNT(*) FROM Reports WHERE User_ID=?", (user_id,)
    ).fetchone()[0]
    conn.close()
    return count

# ── ACTIVITY LOGS ──────────────────────────────────────────────────────────────

def log_activity(user_id, action, detail=""):
    conn = get_conn()
    conn.execute(
        "INSERT INTO ActivityLogs(User_ID, Action, Detail) VALUES(?,?,?)",
        (user_id, action, detail)
    )
    conn.commit()
    conn.close()

def get_recent_logs(user_id, limit=10):
    conn = get_conn()
    rows = conn.execute(
        """SELECT Action, Detail, Logged_At
           FROM ActivityLogs WHERE User_ID=?
           ORDER BY Logged_At DESC LIMIT ?""",
        (user_id, limit)
    ).fetchall()
    conn.close()
    return rows

# ── DASHBOARD AGGREGATES ───────────────────────────────────────────────────────

def get_dashboard_stats(user_id):
    """Returns everything the dashboard route needs in one call."""
    conn = get_conn()

    total_scans = conn.execute(
        "SELECT COUNT(*) FROM Scans WHERE User_ID=?", (user_id,)
    ).fetchone()[0]

    vulnerabilities = conn.execute(
        "SELECT * FROM Vulnerabilities WHERE User_ID=?", (user_id,)
    ).fetchall()

    from parsers.other_parser import parse_tool_output
    vulnerabilities = conn.execute(
    "SELECT * FROM Vulnerabilities WHERE User_ID=?",
    (user_id,)
    ).fetchall()

    def _normalize_category(value):
        category = (value or "").strip().lower()
        if category in {"vulnerability", "configuration", "observation", "informational"}:
            return category
        return "informational"

    def _normalize_severity(value):
        if not value:
            return "Info"
        value = str(value).strip().lower()
        mapping = {
            "critical": "Critical",
            "high": "High",
            "medium": "Medium",
            "low": "Low",
            "info": "Info",
            "informational": "Info",
            "observation": "Info",
        }
        return mapping.get(value, "Info")

    def _is_significant(row):
        category = _normalize_category(
            row["Category"] if "Category" in row.keys()
            else row["category"] if "category" in row.keys()
            else None
        )

        severity = _normalize_severity(
            row["Severity"] if "Severity" in row.keys()
            else row["severity"] if "severity" in row.keys()
            else "Info"
        )

        description = (
            (row["Description"] if "Description" in row.keys()
            else row["description"] if "description" in row.keys()
            else "")
        )
        if description is None:
            description = ""
        description = description.lower()

        cve = (
            row["CVE"] if "CVE" in row.keys()
            else row["cve"] if "cve" in row.keys()
            else ""
        )
        if cve is None:
            cve = ""
        cve = cve.strip()

        if category in {"observation", "informational"}:
            return False

        if severity == "Info" and not cve:
            return False

        noisy_markers = [
            "banner", "server banner", "trace enabled", "tls",
            "ssl", "cipher", "certificate", "header"
        ]

        if any(marker in description for marker in noisy_markers):
            if not cve and severity in {"Info", "Low"}:
                return False

        return True


    deduped = []
    seen = set()

    for row in vulnerabilities:
        if not _is_significant(row):
            continue

        host = (row["Host"] if "Host" in row.keys()
                else row["host"] if "host" in row.keys()
                else "")
        if host is None:
            host = ""
        host = host.strip().lower()

        port = (row["Port"] if "Port" in row.keys()
                else row["port"] if "port" in row.keys()
                else "")
        port = str(port) if port is not None else ""

        service = (row["Service"] if "Service" in row.keys()
                else row["service"] if "service" in row.keys()
                else "")
        if service is None:
            service = ""
        service = service.strip().lower()

        cve = (row["CVE"] if "CVE" in row.keys()
            else row["cve"] if "cve" in row.keys()
            else "")
        if cve is None:
            cve = ""
        cve = cve.strip().lower()

        description = (row["Description"] if "Description" in row.keys()
                    else row["description"] if "description" in row.keys()
                    else "")
        if description is None:
            description = ""
        description = description.strip().lower()

        key = (host, port, service, cve, description)

        if key in seen:
            continue

        seen.add(key)
        deduped.append(row)

    total_vulns = len(deduped)

    counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
    }

    for row in deduped:
        severity = _normalize_severity(
            row["Severity"] if "Severity" in row.keys()
            else row["severity"] if "severity" in row.keys()
            else "Low"
        )

        if severity in counts:
            counts[severity] += 1

    avg_risk = (
        round(sum((row["Risk_Score"] or 0.0) for row in deduped) / len(deduped), 1)
        if deduped else 0.0
    )

    highest_cvss = max(
        ((row["CVSS"] or 0.0) for row in deduped),
        default=0.0
    )

    common_cwe = conn.execute(
        """SELECT CWE, COUNT(*) as cnt
        FROM Vulnerabilities
        WHERE User_ID=? AND CWE IS NOT NULL
        GROUP BY CWE
        ORDER BY cnt DESC
        LIMIT 1""",
        (user_id,)
    ).fetchone()

    false_positives = conn.execute(
        """SELECT COUNT(*) FROM Vulnerabilities
        WHERE User_ID=? AND Status='False Positive'""",
        (user_id,)
    ).fetchone()[0]

    successful_analyses = conn.execute(
        "SELECT COUNT(*) FROM Scans WHERE User_ID=? AND Status='Complete'",
        (user_id,)
    ).fetchone()[0]

    conn.close()

    return {
        "total_scans": total_scans,
        "total_vulns": total_vulns,
        "critical_count": counts["Critical"],
        "high_count": counts["High"],
        "medium_count": counts["Medium"],
        "low_count": counts["Low"],
        "average_risk": avg_risk,
        "highest_cvss": highest_cvss,
        "common_cwe": common_cwe[0] if common_cwe else "N/A",
        "false_positives": false_positives,
        "successful_analyses": successful_analyses,
    }

def get_trend_data(user_id, limit=7):
    """Returns labels and values for the detection trend chart — one point per scan."""
    conn = get_conn()
    rows = conn.execute(
        """SELECT 
               Tool || ' ' || Target as label,
               Vuln_Count as total,
               Scanned_At
           FROM Scans 
           WHERE User_ID=? AND Status='Complete'
           ORDER BY Scanned_At DESC LIMIT ?""",
        (user_id, limit)
    ).fetchall()
    conn.close()
    rows = list(reversed(rows))
    labels = [r[0][:20] for r in rows]   # truncate long names
    values = [r[1] or 0 for r in rows]
    return labels, values

# ── OTP FUNCTIONS ──────────────────────────────────────────────────────────────

def store_otp(user_id, otp_code, purpose, expires_minutes=5):
    from datetime import datetime, timedelta
    conn = get_conn()
    # Invalidate any existing unused OTPs for this user+purpose
    conn.execute(
        "UPDATE OTPStore SET Used=1 WHERE User_ID=? AND Purpose=? AND Used=0",
        (user_id, purpose)
    )
    expires_at = datetime.utcnow() + timedelta(minutes=expires_minutes)
    conn.execute(
        "INSERT INTO OTPStore(User_ID, OTP_Code, Purpose, Expires_At) VALUES(?,?,?,?)",
        (user_id, otp_code, purpose, expires_at.isoformat())
    )
    conn.commit()
    conn.close()


def verify_otp(user_id, otp_code, purpose):
    """Returns True if valid and unexpired, marks it used."""
    from datetime import datetime
    conn = get_conn()
    row = conn.execute(
        """SELECT OTP_ID, Expires_At FROM OTPStore
           WHERE User_ID=? AND OTP_Code=? AND Purpose=? AND Used=0
           ORDER BY Created_At DESC LIMIT 1""",
        (user_id, otp_code, purpose)
    ).fetchone()
 
    if not row:
        conn.close()
        return False
 
    expires_at = datetime.fromisoformat(row["Expires_At"])
    if datetime.utcnow() > expires_at:
        conn.close()
        return False
 
    conn.execute("UPDATE OTPStore SET Used=1 WHERE OTP_ID=?", (row["OTP_ID"],))
    conn.commit()
    conn.close()
    return True
 
 
def cleanup_expired_otps():
    from datetime import datetime
    conn = get_conn()
    conn.execute(
        "DELETE FROM OTPStore WHERE Expires_At < ? OR Used=1",
        (datetime.utcnow().isoformat(),)
    )
    conn.commit()
    conn.close()
 
 
# ── USER SETTINGS ──────────────────────────────────────────────────────────────
 
def get_user_settings(user_id):
    conn = get_conn()
    row = conn.execute(
        "SELECT * FROM UserSettings WHERE User_ID=?", (user_id,)
    ).fetchone()
    conn.close()
    return dict(row) if row else {
        "Recovery_Email": None,
        "Monthly_Digest": 0,
        "Ollama_Model":   "mistral",
        "Ollama_URL":     "http://localhost:11434/api/generate",
    }
 
 
def upsert_user_settings(user_id, recovery_email=None,
                          monthly_digest=None, ollama_model=None, ollama_url=None):
    conn = get_conn()
    existing = conn.execute(
        "SELECT Setting_ID FROM UserSettings WHERE User_ID=?", (user_id,)
    ).fetchone()
 
    if existing:
        fields, vals = [], []
        if recovery_email  is not None: fields.append("Recovery_Email=?");  vals.append(recovery_email)
        if monthly_digest  is not None: fields.append("Monthly_Digest=?");  vals.append(monthly_digest)
        if ollama_model    is not None: fields.append("Ollama_Model=?");    vals.append(ollama_model)
        if ollama_url      is not None: fields.append("Ollama_URL=?");      vals.append(ollama_url)
        if fields:
            vals.append(user_id)
            conn.execute(f"UPDATE UserSettings SET {','.join(fields)} WHERE User_ID=?", vals)
    else:
        conn.execute(
            """INSERT INTO UserSettings(User_ID, Recovery_Email, Monthly_Digest, Ollama_Model, Ollama_URL)
               VALUES(?,?,?,?,?)""",
            (user_id, recovery_email, monthly_digest or 0,
             ollama_model or "mistral", ollama_url or "http://localhost:11434/api/generate")
        )
    conn.commit()
    conn.close()
 
 
# ── DELETION FUNCTIONS ─────────────────────────────────────────────────────────
 
def delete_scan_cascade(scan_id, user_id):
    """Delete one scan and all its associated data. Returns rows deleted."""
    conn = get_conn()
    # Get vuln IDs first for enrichment cascade
    vuln_ids = [r[0] for r in conn.execute(
        "SELECT Vuln_ID FROM Vulnerabilities WHERE Scan_ID=? AND User_ID=?",
        (scan_id, user_id)
    ).fetchall()]
 
    if vuln_ids:
        placeholders = ",".join("?" * len(vuln_ids))
        conn.execute(f"DELETE FROM Enrichment WHERE Vuln_ID IN ({placeholders})", vuln_ids)
 
    conn.execute("DELETE FROM Vulnerabilities WHERE Scan_ID=? AND User_ID=?", (scan_id, user_id))
    conn.execute("DELETE FROM Reports WHERE Scan_ID=? AND User_ID=?", (scan_id, user_id))
    result = conn.execute(
        "DELETE FROM Scans WHERE Scan_ID=? AND User_ID=?", (scan_id, user_id)
    )
    deleted = result.rowcount
    conn.commit()
    conn.close()
    return deleted
 
 
def delete_all_scans_for_user(user_id):
    """Delete all scans and vulnerability data for a user. Logs remain."""
    conn = get_conn()
    vuln_ids = [r[0] for r in conn.execute(
        "SELECT Vuln_ID FROM Vulnerabilities WHERE User_ID=?", (user_id,)
    ).fetchall()]
 
    if vuln_ids:
        placeholders = ",".join("?" * len(vuln_ids))
        conn.execute(f"DELETE FROM Enrichment WHERE Vuln_ID IN ({placeholders})", vuln_ids)
 
    conn.execute("DELETE FROM Vulnerabilities WHERE User_ID=?",  (user_id,))
    conn.execute("DELETE FROM Reports       WHERE User_ID=?",    (user_id,))
    conn.execute("DELETE FROM Scans         WHERE User_ID=?",    (user_id,))
    conn.commit()
    conn.close()
 
 
def delete_user_account(user_id):
    """
    Full account deletion. Keeps ActivityLogs for audit.
    SQLite doesn't enforce FK cascade by default so we delete manually.
    """
    conn = get_conn()
 
    # Cascade through all user data
    vuln_ids = [r[0] for r in conn.execute(
        "SELECT Vuln_ID FROM Vulnerabilities WHERE User_ID=?", (user_id,)
    ).fetchall()]
    if vuln_ids:
        placeholders = ",".join("?" * len(vuln_ids))
        conn.execute(f"DELETE FROM Enrichment WHERE Vuln_ID IN ({placeholders})", vuln_ids)
 
    conn.execute("DELETE FROM Vulnerabilities WHERE User_ID=?", (user_id,))
    conn.execute("DELETE FROM Reports         WHERE User_ID=?", (user_id,))
    conn.execute("DELETE FROM Scans           WHERE User_ID=?", (user_id,))
    conn.execute("DELETE FROM OTPStore        WHERE User_ID=?", (user_id,))
    conn.execute("DELETE FROM UserSettings    WHERE User_ID=?", (user_id,))
    conn.execute("DELETE FROM Users           WHERE User_ID=?", (user_id,))
    # ActivityLogs intentionally kept for audit trail
    conn.commit()
    conn.close()
 
 
# ── USER UPDATE FUNCTIONS ──────────────────────────────────────────────────────
 
def update_user_password(user_id, new_hashed_password):
    conn = get_conn()
    conn.execute(
        "UPDATE Users SET User_Password=?, Modified_At=CURRENT_TIMESTAMP WHERE User_ID=?",
        (new_hashed_password, user_id)
    )
    conn.commit()
    conn.close()
 
 
def update_user_email(user_id, new_email):
    conn = get_conn()
    conn.execute(
        "UPDATE Users SET User_Email=?, Modified_At=CURRENT_TIMESTAMP WHERE User_ID=?",
        (new_email, user_id)
    )
    conn.commit()
    conn.close()
 
 
# ── MONTHLY REPORT DATA ────────────────────────────────────────────────────────
 
def get_monthly_stats(user_id, year, month):
    conn = get_conn()
    prefix = f"{year}-{month:02d}"
 
    total_scans = conn.execute(
        "SELECT COUNT(*) FROM Scans WHERE User_ID=? AND Scanned_At LIKE ?",
        (user_id, f"{prefix}%")
    ).fetchone()[0]
 
    counts = conn.execute(
        """SELECT
               SUM(CASE WHEN v.Severity='Critical' THEN 1 ELSE 0 END),
               SUM(CASE WHEN v.Severity='High'     THEN 1 ELSE 0 END),
               SUM(CASE WHEN v.Severity='Medium'   THEN 1 ELSE 0 END),
               SUM(CASE WHEN v.Severity='Low'      THEN 1 ELSE 0 END),
               SUM(CASE WHEN v.Status='Resolved'   THEN 1 ELSE 0 END),
               SUM(CASE WHEN v.Status='False Positive' THEN 1 ELSE 0 END),
               COUNT(*),
               ROUND(AVG(v.Risk_Score),1)
           FROM Vulnerabilities v
           JOIN Scans s ON v.Scan_ID = s.Scan_ID
           WHERE v.User_ID=? AND s.Scanned_At LIKE ?""",
        (user_id, f"{prefix}%")
    ).fetchone()
 
    top_vulns = [dict(r) for r in conn.execute(
        """SELECT v.CVE, v.Severity, v.Risk_Score, v.Status, v.Host
           FROM Vulnerabilities v
           JOIN Scans s ON v.Scan_ID = s.Scan_ID
           WHERE v.User_ID=? AND s.Scanned_At LIKE ?
           ORDER BY v.Risk_Score DESC LIMIT 10""",
        (user_id, f"{prefix}%")
    ).fetchall()]
 
    conn.close()
 
    return {
        "total_scans":    total_scans,
        "critical":       counts[0] or 0,
        "high":           counts[1] or 0,
        "medium":         counts[2] or 0,
        "low":            counts[3] or 0,
        "resolved":       counts[4] or 0,
        "false_positives":counts[5] or 0,
        "total_vulns":    counts[6] or 0,
        "avg_risk":       counts[7] or 0,
    }, top_vulns
 
# ─ WATCHDOG FOR TIMEOUT ────────────────────────────────────────────────────────

def mark_stuck_scans_failed():
    conn = get_conn()
    conn.execute("""
        UPDATE Scans
        SET Status='Failed'
        WHERE Status='Processing'
        AND datetime(Scanned_At) <= datetime('now','-10 minutes')
    """)
    conn.commit()
    conn.close()

def upsert_vuln_history(user_id, host, port, cve, description):
    fp = f"{host}:{port}:{cve or description[:50]}".lower()
    conn = get_conn()
    row = conn.execute("SELECT * FROM VulnHistory WHERE User_ID=? AND Fingerprint=?", (user_id, fp)).fetchone()
    if row:
        if row["Status"] == "Resolved":
            conn.execute("UPDATE VulnHistory SET Status='Reopened', Last_Seen=CURRENT_TIMESTAMP, Recurrence_Count=Recurrence_Count+1 WHERE History_ID=?", (row["History_ID"],))
        else:
            conn.execute("UPDATE VulnHistory SET Last_Seen=CURRENT_TIMESTAMP WHERE History_ID=?", (row["History_ID"],))
    else:
        conn.execute("INSERT INTO VulnHistory (User_ID, Fingerprint, CVE, Host, Last_Seen) VALUES (?,?,?,?,CURRENT_TIMESTAMP)", (user_id, fp, cve, host))
    conn.commit(); 
    conn.close()

def compare_scans(current_scan_id, previous_scan_id):
    conn = get_conn()
    cur = {f"{v['Host']}:{v['Port']}:{v['CVE']}": v for v in conn.execute("SELECT * FROM Vulnerabilities WHERE Scan_ID=?", (current_scan_id,))}
    prev = {f"{v['Host']}:{v['Port']}:{v['CVE']}": v for v in conn.execute("SELECT * FROM Vulnerabilities WHERE Scan_ID=?", (previous_scan_id,))}
    conn.close()
    fixed   = [k for k in prev if k not in cur]
    new     = [k for k in cur if k not in prev]
    persist = [k for k in cur if k in prev]
    return {"fixed": fixed, "new": new,
            "risk_delta": sum(cur[k]["Risk_Score"] for k in persist) - sum(prev[k]["Risk_Score"] for k in persist)}

def update_scan_stage(scan_id, stage):
    conn = get_conn()
    conn.execute("UPDATE Scans SET Stage=? WHERE Scan_ID=?", (stage, scan_id))
    conn.commit(); conn.close()

def get_cve_cache(cve):
    conn = get_conn()
    row = conn.execute("SELECT * FROM CVECache WHERE CVE=? AND Cached_At >= datetime('now','-24 hours')", (cve,)).fetchone()
    conn.close()
    return dict(row) if row else None

def set_cve_cache(cve, nvd_desc, nvd_refs, epss):
    conn = get_conn()
    conn.execute("INSERT OR REPLACE INTO CVECache (CVE, NVD_Desc, NVD_Refs, EPSS) VALUES (?,?,?,?)", (cve, nvd_desc, nvd_refs, epss))
    conn.commit(); conn.close()

def get_vuln_note(vuln_id):
    conn = get_conn()
    row = conn.execute("SELECT Note_Text FROM VulnNotes WHERE Vuln_ID=?", (vuln_id,)).fetchone()
    conn.close()
    return row["Note_Text"] if row else ""

def save_vuln_note(vuln_id, user_id, note_text):
    conn = get_conn()
    conn.execute("""INSERT INTO VulnNotes (Vuln_ID, User_ID, Note_Text) VALUES (?,?,?)
        ON CONFLICT(Vuln_ID) DO UPDATE SET Note_Text=excluded.Note_Text, Updated_At=CURRENT_TIMESTAMP""",
        (vuln_id, user_id, note_text))
    conn.commit(); conn.close()

def save_parser_verification(scan_id, report_dict):
    conn = get_conn()
    conn.execute("""INSERT INTO ParserVerification (Scan_ID, Report_JSON) VALUES (?,?)
        ON CONFLICT(Scan_ID) DO UPDATE SET Report_JSON=excluded.Report_JSON, Created_At=CURRENT_TIMESTAMP""",
        (scan_id, __import__("json").dumps(report_dict)))
    conn.commit(); conn.close()

def get_parser_verification(scan_id):
    conn = get_conn()
    row = conn.execute("SELECT Report_JSON FROM ParserVerification WHERE Scan_ID=?", (scan_id,)).fetchone()
    conn.close()
    return __import__("json").loads(row["Report_JSON"]) if row else None

def get_active_package():
    conn = get_conn()
    row = conn.execute("SELECT * FROM ThreatIntelPackage WHERE Active=1 ORDER BY Imported_At DESC LIMIT 1").fetchone()
    conn.close()
    return dict(row) if row else None

def get_package_history():
    conn = get_conn()
    rows = conn.execute("SELECT * FROM ThreatIntelPackage ORDER BY Imported_At DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]

def lookup_nvd_local(cve):
    conn = get_conn()
    row = conn.execute("SELECT * FROM NVDLocal WHERE CVE=?", (cve,)).fetchone()
    conn.close()
    return dict(row) if row else None

def lookup_epss_local(cve):
    conn = get_conn()
    row = conn.execute("SELECT EPSS_Score FROM EPSSLocal WHERE CVE=?", (cve,)).fetchone()
    conn.close()
    return row["EPSS_Score"] if row else 0.0

def lookup_kev_local(cve):
    conn = get_conn()
    row = conn.execute("SELECT * FROM KEVLocal WHERE CVE=?", (cve,)).fetchone()
    conn.close()
    return dict(row) if row else None

def lookup_cwe_local(cwe_id):
    conn = get_conn()
    row = conn.execute("SELECT * FROM CWELocal WHERE CWE_ID=?", (cwe_id,)).fetchone()
    conn.close()
    return dict(row) if row else None

def lookup_attack_mapping(cwe_id):
    conn = get_conn()
    rows = conn.execute("SELECT * FROM AttackMapping WHERE CWE_ID=?", (cwe_id,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]

def log_import_history(user_id, package_name, version, datasets, imported, skipped, warnings, errors):
    conn = get_conn()
    conn.execute("""INSERT INTO ImportHistory
        (User_ID, Package_Name, Version, Datasets_Imported, Records_Imported, Records_Skipped, Warnings, Errors)
        VALUES (?,?,?,?,?,?,?,?)""",
        (user_id, package_name, version, ",".join(datasets), imported, skipped,
         __import__("json").dumps(warnings), __import__("json").dumps(errors)))
    conn.commit(); conn.close()

def get_import_history(user_id, limit=15):
    conn = get_conn()
    rows = conn.execute("SELECT * FROM ImportHistory WHERE User_ID=? ORDER BY Imported_At DESC LIMIT ?", (user_id, limit)).fetchall()
    conn.close()
    return [dict(r) for r in rows]

def get_intel_stats():
    conn = get_conn()
    stats = {
        "total_cves": conn.execute("SELECT COUNT(*) FROM NVDLocal").fetchone()[0],
        "total_cwes": conn.execute("SELECT COUNT(*) FROM CWELocal").fetchone()[0],
        "total_kev": conn.execute("SELECT COUNT(*) FROM KEVLocal").fetchone()[0],
        "total_epss": conn.execute("SELECT COUNT(*) FROM EPSSLocal").fetchone()[0],
        "total_attack": conn.execute("SELECT COUNT(*) FROM AttackMapping").fetchone()[0],
    }
    conn.close()
    return stats

def update_vuln_confidence_breakdown(vuln_id, breakdown_json):
    conn = get_conn()
    conn.execute("UPDATE Vulnerabilities SET Confidence_Breakdown=? WHERE Vuln_ID=?", (breakdown_json, vuln_id))
    conn.commit(); conn.close()

def save_scan_completeness(scan_id, report_dict):
    conn = get_conn()
    conn.execute("""INSERT INTO ScanCompleteness (Scan_ID, Report_JSON) VALUES (?,?)
        ON CONFLICT(Scan_ID) DO UPDATE SET Report_JSON=excluded.Report_JSON""",
        (scan_id, __import__("json").dumps(report_dict)))
    conn.commit(); conn.close()

def get_scan_completeness(scan_id):
    conn = get_conn()
    row = conn.execute("SELECT Report_JSON FROM ScanCompleteness WHERE Scan_ID=?", (scan_id,)).fetchone()
    conn.close()
    return __import__("json").loads(row["Report_JSON"]) if row else None

def save_scan_comparison(user_id, current_id, previous_id, fixed_count, new_count, risk_delta):
    conn = get_conn()
    conn.execute("""INSERT INTO ScanComparisons
        (User_ID, Current_Scan_ID, Previous_Scan_ID, Fixed_Count, New_Count, Risk_Delta)
        VALUES (?,?,?,?,?,?)""", (user_id, current_id, previous_id, fixed_count, new_count, risk_delta))
    conn.commit(); conn.close()

def get_posture_trend(user_id, limit=10):
    conn = get_conn()
    rows = conn.execute(
        "SELECT * FROM ScanComparisons WHERE User_ID=? ORDER BY Compared_At ASC LIMIT ?", (user_id, limit)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]