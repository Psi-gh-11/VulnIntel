"""
run_enrichment_pipeline is called in a background thread by main.py
immediately after a scan file is uploaded.

Flow per scan:
1. Parse file → normalized findings
2. Insert each finding into Vulnerabilities table
3. For each finding with a CVE → query NVD, EPSS, check local KEV
4. Calculate risk score
5. Call Ollama for LLM summary + remediation
6. Write all enrichment to Enrichment table
7. Update scan status to Complete
"""

import requests
import json
import os
import re
import sys
from pathlib import Path
from datetime import datetime, timedelta
from concurrent.futures import ThreadPoolExecutor
import time
import json

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

try:
    from parsers.normalizer import normalize
except ImportError:
    from parsers.normalizer import normalize

from database import (
    add_vulnerability, upsert_vuln_history, update_vuln_risk,
    update_vuln_risk_breakdown, add_enrichment, update_scan_status,
    update_scan_counts, update_scan_stage, get_cve_cache, set_cve_cache,
    log_activity
)
import json, time
from concurrent.futures import ThreadPoolExecutor

# ── CONFIG ─────────────────────────────────────────────────────────────────────

OLLAMA_URL   = os.getenv("OLLAMA_URL", "http://localhost:11434/api/generate")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen1.5:2.5b")
KEV_JSON_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_CACHE    = "kev_cache.json"
NVD_BASE     = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_BASE    = "https://api.first.org/data/v1/epss"

# ── DATA QUALITY ─────────────────────────────────────────────────────────────

def normalize_category(value):
    category = (value or "").strip().lower()
    if category in {"vulnerability", "configuration", "observation", "informational"}:
        return category
    return "informational"


def normalize_severity(value):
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


def is_significant_finding(finding):
    category = normalize_category(finding.get("category"))
    severity = normalize_severity(finding.get("severity", "Info"))
    description = (finding.get("description") or "").lower()
    cve = (finding.get("cve") or "").strip()

    if category in {"observation", "informational"}:
        return False
    if severity == "Info" and not cve:
        return False

    noisy_markers = ["banner", "server banner", "trace enabled", "tls", "ssl", "cipher", "certificate", "header"]
    if any(marker in description for marker in noisy_markers):
        if not cve and severity in {"Info", "Low"}:
            return False

    return True


def build_dedupe_key(finding):
    description = re.sub(r"\s+", " ", (finding.get("description") or "").strip().lower())
    host = (finding.get("host") or "unknown").strip().lower()
    port = str(finding.get("port") or "")
    service = (finding.get("service") or "").strip().lower()
    cve = (finding.get("cve") or "").strip().lower()
    category = normalize_category(finding.get("category"))
    return (host, port, service, cve or description, category)


def deduplicate_findings(findings):
    deduped = []
    seen = set()
    for finding in findings or []:
        if not isinstance(finding, dict):
            continue

        normalized = dict(finding)
        normalized["category"] = normalize_category(normalized.get("category"))
        normalized["severity"] = normalize_severity(normalized.get("severity", "Info"))

        if not is_significant_finding(normalized):
            continue

        key = build_dedupe_key(normalized)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(normalized)

    return deduped


def count_severities(findings):
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in findings:
        s = f.get("severity", "Info")
        if s in counts:
            counts[s] += 1
    return counts

# ── ENTRY POINT ────────────────────────────────────────────────────────────────

def run_enrichment_pipeline(scan_id, user_id, tool, file_path, criticality):
    """Called in a background thread from main.py after upload."""
    print(f"[Pipeline] Starting — scan_id={scan_id} tool={tool}")
    update_scan_status(scan_id, "Processing")
    update_scan_stage(scan_id, "Parsing scan")
    pipeline_start = time.time()

    try:
        # Step 1 — Parse and filter dataset used for reporting and scoring
        try:
            findings = deduplicate_findings(normalize(tool, file_path))
        except Exception as e:
            update_scan_status(scan_id, "Failed")
            log_activity(user_id, "Scan Failed", f"Parser Error: {e}")
            raise

        if not findings:
            update_scan_status(scan_id, "No Findings")
            log_activity(user_id, "Scan Complete", f"Scan {scan_id} — 0 findings")
            return

        # Step 2 — Insert vulnerabilities
        vuln_ids = []
        for f in findings:
            vid = add_vulnerability(
                scan_id     = scan_id,
                user_id     = user_id,
                cve         = f["cve"],
                cvss        = f["cvss"],
                cwe         = f["cwe"],
                severity    = f["severity"],
                host        = f["host"],
                port        = f["port"],
                protocol    = f["protocol"],
                service     = f["service"],
                description = f["description"],
                category    = f.get("category", "vulnerability"),
                confidence  = f.get("confidence", 0.5),
                exposure    = f.get("exposure", 0.5),
            )
            upsert_vuln_history(user_id, f["host"], f["port"], f["cve"], f["description"])
            vuln_ids.append((vid, f))

        update_scan_stage(scan_id, "Parsing complete")
        t0 = time.time()

        # Step 3 — Fetch KEV once for entire pipeline run
        kev_set = load_kev()
        update_scan_stage(scan_id, "Enriching CVEs")

        def enrich_one(item):
            vuln_id, finding = item
            cve = finding["cve"]
            nvd_desc = nvd_refs = ""
            epss_score = 0.0
            kev_flag = False
            if cve:
                cached = get_cve_cache(cve)
                if cached:
                    nvd_desc, nvd_refs, epss_score = cached["NVD_Desc"] or "", cached["NVD_Refs"] or "", cached["EPSS"] or 0.0
                else:
                    nvd_desc, nvd_refs = fetch_nvd(cve)
                    epss_score = fetch_epss(cve)
                    set_cve_cache(cve, nvd_desc, nvd_refs, epss_score)
                kev_flag = cve in kev_set

            risk_score, risk_breakdown = calculate_risk(
                cvss=finding["cvss"], epss=epss_score, kev_flag=kev_flag, criticality=criticality,
                confidence=finding.get("confidence", 0.5), exposure=finding.get("exposure", 0.5),
                asset_criticality=normalize_asset_criticality(criticality),
                business_impact=estimate_business_impact(finding),
            )
            update_vuln_risk(vuln_id, risk_score, epss_score)
            update_vuln_risk_breakdown(vuln_id, json.dumps(risk_breakdown))
            ctx = cvss_severity_ctx(finding, nvd_desc)

            ctx["epss"] = epss_score
            ctx["kev"] = kev_flag

            return vuln_id, cve, ctx

        with ThreadPoolExecutor(max_workers=6) as pool:
            enriched_results = list(pool.map(enrich_one, vuln_ids))

        print(f"[Pipeline] Risk+CVE stage took {time.time()-t0:.1f}s")
        update_scan_stage(scan_id, "Running AI analysis")
        t1 = time.time()

        def llm_one(item):
            vuln_id, cve, ctx = item
            summary, remediation = call_ollama(
                cve=cve, 
                cvss=ctx["cvss"], 
                cwe=ctx["cwe"], 
                severity=ctx["severity"], 
                description=ctx["desc"]
            )
            add_enrichment(vuln_id=vuln_id, 
            nvd_desc=ctx["desc"], 
            nvd_refs="", 
            epss_score=ctx.get("epss",0.0), 
            kev_flag=int(ctx.get("kev",False)), 
            llm_summary=summary, 
            llm_remediation=remediation
            )
            return vuln_id

        with ThreadPoolExecutor(max_workers=3) as pool:
            list(pool.map(llm_one, enriched_results))

        print(f"[Pipeline] AI stage took {time.time()-t1:.1f}s")

        update_scan_stage(scan_id, "Finalizing")

        # Step 8 — Update scan counts from the same corrected dataset
        severity_counts = count_severities(findings)
        update_scan_counts(
            scan_id  = scan_id,
            total    = len(findings),
            critical = severity_counts["Critical"],
            high     = severity_counts["High"],
            medium   = severity_counts["Medium"],
            low      = severity_counts["Low"],
        )

        update_scan_status(scan_id, "Complete")
        update_scan_stage(scan_id, "Complete")
        log_activity(user_id, "Scan Complete", f"Scan {scan_id} — {len(findings)} findings")
        print(f"[Pipeline] Done — scan_id={scan_id} total={time.time()-pipeline_start:.1f}s")

    except Exception as e:
        print(f"[Pipeline] ERROR scan_id={scan_id}: {e}")
        update_scan_status(scan_id, "Failed")
        log_activity(user_id, "Scan Failed", str(e))

# ── RISK ENGINE ────────────────────────────────────────────────────────────────

def normalize_epss_value(value):
    if value is None:
        return 0.0
    if isinstance(value, str):
        cleaned = value.strip().replace("%", "")
        try:
            numeric = float(cleaned)
        except ValueError:
            return 0.0
    else:
        numeric = float(value)

    if numeric < 0:
        return 0.0
    if numeric > 1.0:
        return min(1.0, numeric / 100.0)
    return min(1.0, numeric)


def calculate_risk(cvss, epss, kev_flag, criticality, confidence=0.5, exposure=0.5, asset_criticality=0.5, business_impact=0.5):
    """Return a weighted deterministic risk score between 0 and 100."""
    cvss_component = (max(0.0, min(10.0, float(cvss or 0.0))) / 10.0) * 0.36
    epss_score = normalize_epss_value(epss)
    epss_component = epss_score * 0.22
    kev_component = 0.06 if kev_flag else 0.0
    exploit_component = 0.04 if (kev_flag or epss_score >= 0.25) else 0.0
    confidence_component = max(0.0, min(1.0, float(confidence or 0.0))) * 0.08
    exposure_component = max(0.0, min(1.0, float(exposure or 0.0))) * 0.07
    asset_component = max(0.0, min(1.0, float(asset_criticality or 0.0))) * 0.06
    business_component = max(0.0, min(1.0, float(business_impact or 0.0))) * 0.06

    criticality_multiplier = {
        "Low": 0.9,
        "Medium": 1.0,
        "High": 1.08,
        "Critical": 1.14,
    }.get(str(criticality or "Medium").strip().capitalize(), 1.0)

    raw = (
        cvss_component + epss_component + kev_component + exploit_component +
        confidence_component + exposure_component + asset_component + business_component
    ) * criticality_multiplier  # now 0.0–1.08 range, not pre-multiplied by 100

    # Soft-saturating curve instead of a hard clip — approaches 100 asymptotically,
    # so two different Critical findings don't both flatten to exactly 100.
    breakdown = {
        "CVSS": round(cvss_component*100*criticality_multiplier,1),
        "EPSS": round(epss_component*100*criticality_multiplier,1),
        "KEV": round(kev_component*100*criticality_multiplier,1),
        "Exploit_Availability": round(exploit_component*100*criticality_multiplier,1),
        "Confidence": round(confidence_component*100*criticality_multiplier,1),
        "Exposure": round(exposure_component*100*criticality_multiplier,1),
        "Asset_Criticality": round(asset_component*100*criticality_multiplier,1),
        "Business_Impact": round(business_component*100*criticality_multiplier,1),
    }
    score = 100 * (1 - pow(2.718281828, -2.1 * raw))
    return round(min(max(score,0.0),99.5),2), breakdown


def normalize_asset_criticality(value):
    mapping = {"Low": 0.3, "Medium": 0.5, "High": 0.75, "Critical": 0.95}
    normalized = str(value or "").strip().capitalize()
    return mapping.get(normalized, 0.5)


def estimate_business_impact(finding):
    category = normalize_category(finding.get("category"))
    severity = normalize_severity(finding.get("severity", "Info"))
    if category == "vulnerability":
        return 0.82 if severity in {"Critical", "High"} else 0.6
    if category == "configuration":
        return 0.45
    return 0.2

# ── NVD ────────────────────────────────────────────────────────────────────────

def fetch_nvd(cve_id):
    """
    Queries the NVD API for description and references.
    Returns (description_str, references_str).
    Free tier — no API key needed for low volume.
    """
    try:
        resp = requests.get(
            NVD_BASE,
            params={"cveId": cve_id},
            timeout=10,
            headers={"User-Agent": "VulnIntel/1.0"}
        )
        if resp.status_code != 200:
            return "", ""

        data = resp.json()
        vulns = data.get("vulnerabilities", [])
        if not vulns:
            return "", ""

        cve_data    = vulns[0]["cve"]
        descriptions= cve_data.get("descriptions", [])
        desc_en     = next(
            (d["value"] for d in descriptions if d["lang"] == "en"), ""
        )
        references  = cve_data.get("references", [])
        refs_str    = " | ".join(r["url"] for r in references[:5])

        return desc_en, refs_str

    except Exception as e:
        print(f"[NVD] Error for {cve_id}: {e}")
        return "", ""

# ── EPSS ───────────────────────────────────────────────────────────────────────

def fetch_epss(cve_id):
    """
    Queries the official FIRST.org EPSS API and returns a score between 0.0 and 1.0.
    If no match exists, returns 0.0 so the engine can leave EPSS unavailable.
    """
    if not cve_id:
        return 0.0
    try:
        resp = requests.get(
            EPSS_BASE,
            params={"cve": cve_id},
            timeout=8,
            headers={"User-Agent": "VulnIntel/1.0"},
        )
        if resp.status_code != 200:
            return 0.0

        data = resp.json()
        items = data.get("data", [])
        if not items:
            return 0.0

        item = items[0]
        epss = item.get("epss")
        if epss is None:
            return 0.0
        return normalize_epss_value(epss)

    except Exception as e:
        print(f"[EPSS] Error for {cve_id}: {e}")
        return 0.0

# ── CISA KEV ───────────────────────────────────────────────────────────────────

def load_kev():
    """
    Returns a set of CVE IDs in the CISA KEV catalog.
    Downloads fresh copy if cache is older than 24 hours.
    """
    if _kev_cache_fresh():
        return _read_kev_cache()

    try:
        resp = requests.get(KEV_JSON_URL, timeout=15)
        if resp.status_code != 200:
            return _read_kev_cache()  # fall back to old cache

        data = resp.json()
        vulns= data.get("vulnerabilities", [])
        kev_set = {v["cveID"] for v in vulns}

        with open(KEV_CACHE, "w") as f:
            json.dump({"fetched_at": datetime.utcnow().isoformat(),
                       "cves": list(kev_set)}, f)

        print(f"[KEV] Refreshed — {len(kev_set)} entries")
        return kev_set

    except Exception as e:
        print(f"[KEV] Download error: {e}")
        return _read_kev_cache()

def _kev_cache_fresh():
    if not os.path.exists(KEV_CACHE):
        return False
    try:
        with open(KEV_CACHE) as f:
            data = json.load(f)
        fetched = datetime.fromisoformat(data["fetched_at"])
        return datetime.utcnow() - fetched < timedelta(hours=24)
    except Exception:
        return False

def _read_kev_cache():
    if not os.path.exists(KEV_CACHE):
        return set()
    try:
        with open(KEV_CACHE) as f:
            data = json.load(f)
        return set(data.get("cves", []))
    except Exception:
        return set()

# ── OLLAMA ─────────────────────────────────────────────────────────────────────

def call_ollama(cve, cvss, cwe, severity, description):
    """
    Sends enriched vulnerability data to local Ollama LLM.
    Returns (summary, remediation) as strings.
    Falls back to deterministic guidance if Ollama is unavailable.
    """
    cve_str = cve or "No CVE assigned"
    cwe_str = cwe or "Unknown"

    prompt = f"""You are a cybersecurity analyst writing findings for a VAPT report.

Vulnerability Details:
- CVE: {cve_str}
- CVSS Score: {cvss}
- Severity: {severity}
- CWE: {cwe_str}
- Description: {description[:600]}

Respond in exactly this format, no extra text:

TECHNICAL_IMPACT:
[2 sentences — what can an attacker do if they exploit this, and what system access or data is at risk]

BUSINESS_IMPACT:
[1 sentence — what does this mean for the organisation in plain language]

REMEDIATION:
- [Step 1]
- [Step 2]
- [Step 3]"""

    models = []
    for candidate in [OLLAMA_MODEL, os.getenv("OLLAMA_MODEL", "mistral"), "mistral", "llama3"]:
        if candidate and candidate not in models:
            models.append(candidate)

    last_error = None
    for model in models:
        try:
            resp = requests.post(
                OLLAMA_URL,
                json={
                    "model": model,
                    "prompt": prompt,
                    "stream": False,
                },
                timeout=60,
            )
            if resp.status_code != 200:
                last_error = f"Ollama returned {resp.status_code} for {model}"
                continue

            text = resp.json().get("response", "")
            summary, remediation = parse_ollama_response(text)
            if summary or remediation:
                return summary, remediation
            break
        except Exception as e:
            last_error = str(e)
            print(f"[Ollama] Error for {model}: {e}")

    fallback_summary = (
        f"{severity} severity finding affecting {cve_str}. "
        "Manual investigation is recommended and the issue should be triaged with patching or mitigation planning."
    )
    fallback_remediation = (
        "- Validate the affected asset and confirm the exposure path.\n"
        "- Apply the vendor patch, configuration fix, or compensating control.\n"
        "- Re-scan the asset and verify the remediation outcome."
    )
    if last_error:
        print(f"[Ollama] Falling back to deterministic guidance: {last_error}")
    return fallback_summary, fallback_remediation

def parse_ollama_response(text):
    """Splits Ollama response into summary and remediation sections."""
    summary     = ""
    remediation = ""

    if "TECHNICAL_IMPACT:" in text:
        after = text.split("TECHNICAL_IMPACT:", 1)[1]
        if "BUSINESS_IMPACT:" in after:
            tech   = after.split("BUSINESS_IMPACT:", 1)[0].strip()
            rest   = after.split("BUSINESS_IMPACT:", 1)[1]
            if "REMEDIATION:" in rest:
                biz    = rest.split("REMEDIATION:", 1)[0].strip()
                remed  = rest.split("REMEDIATION:", 1)[1].strip()
                summary     = f"{tech}\n\n{biz}"
                remediation = remed
            else:
                summary = tech
        else:
            summary = after.strip()

    return summary, remediation

# ── UTILS ──────────────────────────────────────────────────────────────────────

def count_severities(findings):
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in findings:
        s = f.get("severity", "Info")
        if s in counts:
            counts[s] += 1
    return counts

def cvss_severity_ctx(finding, desc):
    return {"cvss": finding["cvss"], "cwe": finding["cwe"], "severity": finding["severity"], "desc": desc or finding["description"]}