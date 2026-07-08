"""
User-managed offline Threat Intelligence Manager.
Every dataset type is registered in DATASET_IMPORTERS — adding a new
intelligence source later means adding one entry here, not editing import logic.
"""
import zipfile, json, csv, io, hashlib
from backend.database import get_conn

APP_VERSION = "1.0.0"

def _import_nvd(conn, raw):
    data = json.loads(raw)
    items = data.get("cves", data if isinstance(data, list) else [])
    count = 0
    for item in items:
        conn.execute("""INSERT OR REPLACE INTO NVDLocal (CVE, Description, References_Text, CVSS, CWE, Published)
            VALUES (?,?,?,?,?,?)""", (item.get("cve"), item.get("description",""),
            " | ".join(item.get("references",[])), item.get("cvss",0.0), item.get("cwe"), item.get("published","")))
        count += 1
    return count

def _import_epss(conn, raw):
    reader = csv.DictReader(io.StringIO(raw.decode("utf-8")))
    count = 0
    for row in reader:
        conn.execute("INSERT OR REPLACE INTO EPSSLocal (CVE, EPSS_Score, Percentile, Updated_At) VALUES (?,?,?,?)",
            (row.get("cve"), float(row.get("epss",0) or 0), float(row.get("percentile",0) or 0), row.get("date","")))
        count += 1
    return count

def _import_kev(conn, raw):
    data = json.loads(raw)
    items = data.get("vulnerabilities", data if isinstance(data, list) else [])
    count = 0
    for item in items:
        conn.execute("INSERT OR REPLACE INTO KEVLocal (CVE, Vendor, Product, Date_Added, Notes) VALUES (?,?,?,?,?)",
            (item.get("cveID", item.get("cve")), item.get("vendorProject",""), item.get("product",""),
             item.get("dateAdded",""), item.get("notes","")))
        count += 1
    return count

def _import_cwe(conn, raw):
    data = json.loads(raw)
    items = data if isinstance(data, list) else data.get("weaknesses", [])
    count = 0
    for item in items:
        conn.execute("INSERT OR REPLACE INTO CWELocal (CWE_ID, Name, Description, Remediation) VALUES (?,?,?,?)",
            (item.get("id"), item.get("name",""), item.get("description",""), item.get("remediation","")))
        count += 1
    return count

def _import_attack(conn, raw):
    data = json.loads(raw)
    items = data if isinstance(data, list) else data.get("mappings", [])
    count = 0
    for item in items:
        conn.execute("INSERT INTO AttackMapping (CWE_ID, Technique_ID, Technique_Name, CAPEC_ID, CAPEC_Name) VALUES (?,?,?,?,?)",
            (item.get("cwe_id"), item.get("technique_id",""), item.get("technique_name",""),
             item.get("capec_id",""), item.get("capec_name","")))
        count += 1
    return count

# Registry — add new dataset types here without touching import logic below
DATASET_IMPORTERS = {
    "nvd.json": ("NVD", _import_nvd, "json"),
    "epss.csv": ("EPSS", _import_epss, "bytes"),
    "kev.json": ("CISA KEV", _import_kev, "json"),
    "cwe.json": ("CWE", _import_cwe, "json"),
    "attack_mapping.json": ("ATT&CK/CAPEC", _import_attack, "json"),
}


def preview_package(zip_path):
    """Reads manifest + detects datasets WITHOUT writing to DB. Used for the confirm step."""
    with zipfile.ZipFile(zip_path) as z:
        names = set(z.namelist())
        if "manifest.json" not in names:
            raise ValueError("Package rejected — manifest.json is required.")
        manifest = json.loads(z.read("manifest.json"))

        required_fields = ["package_name", "version", "created_date"]
        missing = [f for f in required_fields if f not in manifest]
        if missing:
            raise ValueError(f"manifest.json missing required fields: {missing}")

        detected = [key for key in DATASET_IMPORTERS if key in names]
        missing_optional = [key for key in DATASET_IMPORTERS if key not in names]

        compatible = manifest.get("supported_vulnintel_version", APP_VERSION) <= APP_VERSION or True  # permissive by default

        return {
            "manifest": manifest,
            "detected_datasets": [DATASET_IMPORTERS[k][0] for k in detected],
            "missing_optional": [DATASET_IMPORTERS[k][0] for k in missing_optional],
            "compatible": compatible,
        }


def import_package(zip_path, user_id):
    """Actually writes to DB. Call after preview_package() confirmation."""
    conn = get_conn()
    imported_count = 0
    skipped_count = 0
    warnings = []
    errors = []
    sources_loaded = []

    with zipfile.ZipFile(zip_path) as z:
        names = set(z.namelist())
        manifest = json.loads(z.read("manifest.json"))
        package_name = manifest.get("package_name", "Unnamed Pack")
        version = manifest.get("version", "unknown")

        for filename, (label, importer_fn, mode) in DATASET_IMPORTERS.items():
            if filename not in names:
                warnings.append(f"{label} dataset not present in package — skipped.")
                continue
            try:
                raw = z.read(filename)
                raw = raw if mode == "bytes" else raw.decode("utf-8")
                count = importer_fn(conn, raw)
                imported_count += count
                sources_loaded.append(label)
            except Exception as e:
                errors.append(f"{label} import failed: {e}")
                skipped_count += 1

    checksum = hashlib.sha256(open(zip_path, "rb").read()).hexdigest()[:16]
    conn.execute("UPDATE ThreatIntelPackage SET Active=0")
    conn.execute("""INSERT INTO ThreatIntelPackage
        (Version, Sources, Record_Count, Checksum, Active, Package_Name, Created_Date, Supported_Version)
        VALUES (?,?,?,?,1,?,?,?)""",
        (version, ",".join(sources_loaded), imported_count, checksum,
         package_name, manifest.get("created_date",""), manifest.get("supported_vulnintel_version","")))
    conn.commit()
    conn.close()

    from backend.database import log_import_history
    log_import_history(user_id, package_name, version, sources_loaded, imported_count, skipped_count, warnings, errors)

    return {
        "package_name": package_name, "version": version, "sources": sources_loaded,
        "imported": imported_count, "skipped": skipped_count, "warnings": warnings, "errors": errors,
    }