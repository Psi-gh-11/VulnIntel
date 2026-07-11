from dotenv import load_dotenv
load_dotenv()
from flask import (Flask, render_template, request, redirect, session, jsonify, send_file)
from database import (init_db, add_user, get_user, get_email,
    create_scan, update_scan_status, update_scan_counts, has_active_scan,
    get_scans_by_user, get_latest_scan, get_scan, get_scan_completeness,
    add_vulnerability, get_vulns_by_scan, get_vuln, update_vuln_status,
    add_enrichment, get_enrichment, get_enrichments_by_scan,
    update_enrichment_llm, mark_stuck_scans_failed, get_parser_verification,
    create_report, get_reports_by_user, count_reports_by_user, compare_scans,
    log_activity, get_recent_logs, get_vuln_note, save_vuln_note,
    get_dashboard_stats, get_trend_data, get_conn, save_scan_comparison, get_posture_trend)
from email_service import (generate_otp, send_email, otp_email, password_changed_email, 
    monthly_report_email)
from file_validator import validate_upload
from database import (store_otp, verify_otp, cleanup_expired_otps,get_user_settings, 
    upsert_user_settings, delete_scan_cascade, delete_all_scans_for_user, 
    delete_user_account, update_user_password, update_user_email, 
    get_monthly_stats, get_conn)
from datetime import datetime
import requests as req
from enrichment import run_enrichment_pipeline, call_ollama, is_significant_finding, build_dedupe_key
import bcrypt
import os, threading, json
from graph_engine import build_attack_graph, find_choke_point, graph_to_json
from datetime import datetime, timedelta

app = Flask(__name__)
import json as _json
app.jinja_env.filters['from_json'] = lambda s: _json.loads(s) if s else {}
app.secret_key = os.getenv("SECRET_KEY", "dev-secret-change-this")
UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
init_db()
mark_stuck_scans_failed()

# ── OFFLINE THREAT INTEL AUTO-IMPORT ────────────────────────────────────────────
# Runs once at every startup. Watches updates/ for a new signed package,
# verifies it (hash + signature, zero network), and imports it automatically.
# See updater/import_package.py — this makes NO network calls.
import sys as _sys
from pathlib import Path as _Path
_ROOT_DIR = _Path(__file__).resolve().parents[1]
if str(_ROOT_DIR) not in _sys.path:
    _sys.path.insert(0, str(_ROOT_DIR))

try:
    from updater.import_package import ThreatIntelImporter
    from backend.database import get_active_package as _get_active_pkg
    _active = _get_active_pkg()
    _current_version = _active.get("Version") if _active else None
    _intel_result = ThreatIntelImporter().check_and_import(current_version=_current_version)
    if _intel_result.get("status") == "processed":
        for _r in _intel_result["results"]:
            print(f"[intel-auto-import] {_r.get('status')}: {_r.get('file')} — {_r.get('reason', _r.get('version', ''))}")

    # Live folder monitoring — imports instantly if a package is copied in
    # while the app is already running, instead of waiting for next restart.
    from updater.folder_watcher import start_watching

    def _current_version_lookup():
        pkg = _get_active_pkg()
        return pkg.get("Version") if pkg else None

    start_watching(ThreatIntelImporter(), _current_version_lookup)
except Exception as _e:
    print(f"[intel-auto-import] skipped due to error (app will still start): {_e}")

# ── HELPERS ────────────────────────────────────────────────────────────────────

def login_required(f):
    """Decorator — redirect to login if no session."""
    from functools import wraps
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "User_ID" not in session:
            return redirect("/login")
        return f(*args, **kwargs)
    return wrapper

def _send_otp(user_id, email, username, purpose, expires=5):
    """Generate OTP, store it, send email. Returns (ok, error)."""
    cleanup_expired_otps()
    otp = generate_otp()
    store_otp(user_id, otp, purpose, expires)
    html = otp_email(username, otp, purpose, expires)
    ok, err = send_email(email, f"VulnIntel — Your OTP for {purpose.replace('_',' ').title()}", html)
    return ok, err

def alert(message, redirect_to):
    """Inline JS alert then redirect. Temporary until you build flash messages."""
    return f"<script>alert('{message}'); window.location.href='{redirect_to}';</script>"

def classify_risk(risk_score):
    if risk_score >= 80:
        return "Critical"
    elif risk_score >= 60:
        return "High"
    elif risk_score >= 40:
        return "Medium"
    return "Low"


def get_risk_class(risk_score):
    if risk_score is None:
        return "sev-low"
    if risk_score >= 80:
        return "sev-critical"
    if risk_score >= 60:
        return "sev-high"
    if risk_score >= 40:
        return "sev-medium"
    return "sev-low"


def derive_dashboard_confidence(vulnerability):
    description = (vulnerability.get("Description") or "").lower()
    if vulnerability.get("CVE"):
        return 0.92
    if any(keyword in description for keyword in ["banner", "trace enabled", "cipher", "tls 1.0", "server banner", "header"]):
        return 0.45
    if any(keyword in description for keyword in ["path traversal", "sql", "xss", "command injection", "remote code"]):
        return 0.82
    return 0.68


def filter_display_vulns(vulns):
    def _as_mapping(item):
        if isinstance(item, dict):
            return item
        if hasattr(item, "keys"):
            try:
                return {k: item[k] for k in item.keys()}
            except Exception:
                pass
        return {}

    filtered = []
    seen_keys = set()
    for vuln in vulns or []:
        vuln = _as_mapping(vuln)
        normalized = {
            "cve": vuln.get("CVE") or vuln.get("cve") or "",
            "cvss": float(vuln.get("CVSS") or vuln.get("cvss") or 0.0),
            "cwe": vuln.get("CWE") or vuln.get("cwe"),
            "severity": vuln.get("Severity") or vuln.get("severity") or "Info",
            "host": vuln.get("Host") or vuln.get("host") or "Unknown",
            "port": vuln.get("Port") or vuln.get("port") or "",
            "protocol": vuln.get("Protocol") or vuln.get("protocol") or "",
            "service": vuln.get("Service") or vuln.get("service") or "",
            "description": vuln.get("Description") or vuln.get("description") or "",
            "category": vuln.get("Category") or vuln.get("category") or "vulnerability",
            "confidence": vuln.get("Confidence") or vuln.get("confidence") or 0.5,
            "exposure": vuln.get("Exposure") or vuln.get("exposure") or 0.5,
        }
        if not is_significant_finding(normalized):
            continue

        key = build_dedupe_key(normalized)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        filtered.append(vuln)

    return filtered

# ── PUBLIC ROUTES ──────────────────────────────────────────────────────────────

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/about")
def about():
    return render_template("about.html")

@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        username    = request.form["username"].strip()
        email       = request.form["email"].strip()
        password    = request.form["password"]
        confirm_pwd = request.form["confirm_pwd"]

        if get_user(username):
            return alert("Error: Username already exists!", "/signup")
        if get_email(email):
            return alert("Error: Email already registered!", "/signup")
        if password != confirm_pwd:
            return alert("Error: Passwords do not match!", "/signup")
        if len(password) < 10:
            return alert("Error: Password too short!", "/signup")

        hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
        add_user(username, email, hashed, request.remote_addr)
        return redirect("/login")

    return render_template("signup.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        user     = get_user(username)

        if user is None:
            return alert("Error: Username not found!", "/login")
        if not bcrypt.checkpw(password.encode(), user["User_Password"].encode()):
            return alert("Error: Incorrect password!", "/login")

        session["User_ID"]   = user["User_ID"]
        session["User_Name"] = user["User_Name"]
        log_activity(user["User_ID"], "Login", f"IP: {request.remote_addr}")
        return redirect("/dashboard")

    return render_template("login.html")

@app.route("/logout")
def logout():
    if "User_ID" in session:
        log_activity(session["User_ID"], "Logout")
    session.clear()
    return redirect("/login")

# ── DASHBOARD ──────────────────────────────────────────────────────────────────

@app.route("/dashboard")
@login_required
def dashboard():
    uid   = session["User_ID"]
    stats = get_dashboard_stats(uid)

    # Latest scan data for the risk engine table
    # Allow switching scans via ?scan_id= query param
    all_scans = get_scans_by_user(uid)
    requested_id = request.args.get("scan_id")
    if requested_id:
        try:
            latest = get_scan(int(requested_id))
            if latest and latest["User_ID"] != uid:
                latest = get_latest_scan(uid)
        except (ValueError, TypeError):
            latest = get_latest_scan(uid)
    else:
        latest = get_latest_scan(uid)
        vulns  = []
    enriched_top = None
    ai_summary   = "No scans performed yet."
    cvss = epss = confidence = risk_percent = 0
    cisa_kev = cwe = exploit_available = "N/A"
    asset_criticality = business_impact = risk_level = "N/A"

    if latest:
        vulns = [dict(v) for v in get_vulns_by_scan(latest["Scan_ID"])]
        deduped_vulns = filter_display_vulns(vulns)

        # Enrich display fields
        for v in deduped_vulns:
            e = get_enrichment(v["Vuln_ID"])
            v["epss"] = round(e["EPSS_Score"], 4) if e else 0
            v["kev"]    = "Yes" if (e and e["KEV_Flag"]) else "No"
            v["risk"]   = round(v["Risk_Score"], 1)
            v["status"] = v["Status"]
            v["category"] = v.get("Category") or "vulnerability"

        vulns = deduped_vulns

        # Top vulnerability for the risk engine panel
        if vulns:
            top    = vulns[0]
            top_e  = get_enrichment(top["Vuln_ID"])
            cvss             = top["CVSS"]
            epss             = top.get("epss", 0)
            cisa_kev         = top.get("kev", "No")
            cwe              = top["CWE"] or "N/A"
            exploit_available= "Yes" if epss > 50 else "No"
            asset_criticality= latest["Criticality"]
            risk_percent     = round(min(100.0, sum(v.get("Risk_Score", 0) or 0 for v in vulns) / max(1, len(vulns))))
            risk_level       = classify_risk(risk_percent)
            confidence       = round(derive_dashboard_confidence(top) * 100)
            business_impact  = risk_level

            if top_e and top_e["LLM_Summary"]:
                ai_summary = top_e["LLM_Summary"]

    # Trend chart
    trend_labels, trend_values = get_trend_data(uid)

    # Recent activity log
    logs = []
    for row in get_recent_logs(uid, 8):
        logs.append(f"[{row['Logged_At']}] {row['Action']} — {row['Detail']}")

    return render_template(
        "dashboard.html",
        all_scans = [dict(s) for s in all_scans],
        current_scan_id = latest["Scan_ID"] if latest else None,
        current_scan_status = latest["Status"] if latest else None,
        risk_percent       = risk_percent,
        risk_level         = risk_level,
        critical_count     = stats["critical_count"],
        high_count         = stats["high_count"],
        medium_count       = stats["medium_count"],
        low_count          = stats["low_count"],
        total_vulnerabilities = stats["total_vulns"],
        reports_generated  = count_reports_by_user(uid),
        cvss               = cvss,
        epss               = epss,
        cisa_kev           = cisa_kev,
        cwe                = cwe,
        exploit_available  = exploit_available,
        asset_criticality  = asset_criticality,
        business_impact    = business_impact,
        confidence         = confidence,
        ai_summary         = ai_summary,
        trend_labels       = trend_labels,
        trend_values       = trend_values,
        vulnerabilities    = vulns[:10],
        logs               = logs,
        total_scans        = stats["total_scans"],
        successful_analyses= stats["successful_analyses"],
        false_positives    = stats["false_positives"],
        average_risk       = stats["average_risk"],
        highest_cvss       = stats["highest_cvss"],
        common_cwe         = stats["common_cwe"],
    )

@app.route("/scan_status")
@login_required
def scan_status():
    scan_id = request.args.get("scan_id")
    if not scan_id:
        return jsonify({"error": "scan_id required"}), 400

    try:
        scan_id = int(scan_id)
    except (ValueError, TypeError):
        return jsonify({"error": "invalid scan_id"}), 400

    scan = get_scan(scan_id)
    if not scan or scan["User_ID"] != session["User_ID"]:
        return jsonify({"error": "scan not found"}), 404

    return jsonify({
        "scan_id": scan_id,
        "status": scan["Status"],
        "stage": scan["Stage"] if "Stage" in scan.keys() else "Processing",
    })

@app.route("/dashboard/regenerate_summary", methods=["POST"])
@login_required
def regenerate_summary():
    uid     = session["User_ID"]
    scan_id = request.form.get("scan_id")

    if not scan_id:
        return jsonify({"error": "No scan ID provided."})

    try:
        scan_id = int(scan_id)
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid scan ID."})

    # Get top 5 vulns by risk score for this scan
    vulns    = filter_display_vulns([dict(v) for v in get_vulns_by_scan(scan_id)])
    scan     = get_scan(scan_id)
    stats    = get_dashboard_stats(uid)

    if not vulns:
        return jsonify({"error": "No vulnerabilities found for this scan."})

    top_vulns = vulns[:5]
    vuln_lines = "\n".join(
        f"- {v.get('CVE','N/A')} | CVSS {v.get('CVSS',0)} | "
        f"Severity {v.get('Severity','?')} | Risk {v.get('Risk_Score',0)}% | "
        f"CWE {v.get('CWE','?')} | Host {v.get('Host','?')}"
        for v in top_vulns
    )

    prompt = f"""You are a cybersecurity analyst writing an AI threat intelligence summary.

Scan details:
- Target: {scan['Target'] if scan else 'Unknown'}
- Tool: {scan['Tool'].upper() if scan else 'Unknown'}
- Asset Criticality: {scan['Criticality'] if scan else 'Unknown'}
- Total Findings: {len(vulns)}
- Critical: {stats['critical_count']} | High: {stats['high_count']} | Medium: {stats['medium_count']} | Low: {stats['low_count']}
- Average Risk Score: {stats['average_risk']}%
- Highest CVSS: {stats['highest_cvss']}

Top findings by risk score:
{vuln_lines}

Write a 3-4 sentence executive threat intelligence summary for this scan.
Focus on: overall risk posture, most dangerous findings, and immediate priorities.
Write in plain professional English. With clean bullet points, not paragraph form."""

    try:
        import requests as req
        ollama_url   = os.getenv("OLLAMA_URL",   "http://localhost:11434/api/generate")
        user_settings = get_user_settings(uid)
        preferred_models = []
        if user_settings and user_settings.get("Ollama_Model"):
            preferred_models.append(user_settings["Ollama_Model"])
        preferred_models.extend([os.getenv("OLLAMA_MODEL", "qwen1.5:2.5b"), "mistral", "llama3"])
        preferred_models = list(dict.fromkeys([m for m in preferred_models if m]))

        last_error = None
        for model in preferred_models:
            try:
                resp = req.post(
                    ollama_url,
                    json={"model": model, "prompt": prompt, "stream": False},
                    timeout=120,
                )
                if resp.status_code != 200:
                    last_error = f"Ollama returned {resp.status_code} for {model}"
                    continue

                summary = resp.json().get("response", "").strip()
                if not summary:
                    last_error = "Model returned empty response."
                    continue

                # Save it back to the top vuln's enrichment record so it persists
                top_vuln_id = top_vulns[0]["Vuln_ID"]
                enrichment  = get_enrichment(top_vuln_id)
                if enrichment:
                    update_enrichment_llm(
                        top_vuln_id,
                        summary,
                        enrichment["LLM_Remediation"] or ""
                    )

                log_activity(uid, "AI Summary Regenerated", f"Scan {scan_id}")
                return jsonify({"summary": summary})
            except Exception as exc:
                last_error = str(exc)

        return jsonify({"error": last_error or "AI summary unavailable — Ollama is not responding."})

    except Exception as e:
        return jsonify({"error": str(e)})


# ── UPLOAD ─────────────────────────────────────────────────────────────────────

@app.route("/upload", methods=["GET", "POST"])
@login_required
def upload():
    if request.method == "POST":
        uid         = session["User_ID"]
        tool        = request.form.get("tool")
        target      = request.form.get("target", "").strip()
        criticality = request.form.get("criticality", "Medium")
        file        = request.files.get("scan_file")
        if not file or file.filename == "":
            return jsonify({"error": "No file selected."}), 400
        if not target:
            return jsonify({"error": "Target is required."}), 400
        existing_id = has_active_scan(uid, target, tool)
        if existing_id:
            return jsonify({
                "error": "A scan for this target is already processing. Please wait for it to complete.",
                "scan_id": existing_id
            }), 409
        filename  = f"{uid}_{tool}_{file.filename}"
        file_path = os.path.join(UPLOAD_FOLDER, filename)
        file.save(file_path)
 
        # Validate
        valid, err_msg, detected = validate_upload(file_path, file.filename, tool)
        if not valid:
            os.remove(file_path)
            return jsonify({"error": err_msg, "detected": detected}), 422
 
        scan_id = create_scan(uid, detected or tool, target, criticality, filename)
        log_activity(uid, "Upload", f"{(detected or tool).upper()} scan on {target}")
        try:
            thread = threading.Thread(
                target=run_enrichment_pipeline,
                args=(scan_id, uid, detected or tool, file_path, criticality),
                daemon=True
            )
            thread.start()
        except Exception as e:
            update_scan_status(scan_id, "Failed")
            log_activity(uid, "Scan Failed", f"Thread Error: {e}")
        return jsonify({"success": True, "scan_id": scan_id})
    return render_template("upload.html")

# ── ANALYZE ────────────────────────────────────────────────────────────────────

@app.route("/analyze")
@login_required
def analyze():
    uid   = session["User_ID"]
    scans = get_scans_by_user(uid)
    scan_id = request.args.get("scan_id")

    vulns    = []
    selected = None

    if scan_id:
        selected = get_scan(scan_id)
        raw = get_vulns_by_scan(scan_id)
        for v in raw:
            d = dict(v)
            e = get_enrichment(d["Vuln_ID"])
            d["enrichment"] = dict(e) if e else {}
            try:
                d["risk_breakdown"] = json.loads(d.get("Risk_Breakdown") or "{}")
            except Exception:
                d["risk_breakdown"] = {}
            try:
                d["confidence_data"] = json.loads(d.get("Confidence_Breakdown") or "{}")
            except Exception:
                d["confidence_data"] = {}
            vulns.append(d)
    elif scans:
        # Default to latest scan
        return redirect(f"/analyze?scan_id={scans[0]['Scan_ID']}")

    return render_template(
        "analyze.html",
        scans    = [dict(s) for s in scans],
        selected = dict(selected) if selected else None,
        vulns    = vulns,
    )

@app.route("/analyze/update_status", methods=["POST"])
@login_required
def update_status():
    vuln_id = request.form.get("vuln_id")
    status  = request.form.get("status")
    allowed = ("Open", "In Progress", "Resolved", "False Positive")
    if status not in allowed:
        return jsonify({"error": "Invalid status"}), 400
    update_vuln_status(vuln_id, status)
    log_activity(session["User_ID"], "Status Update",
                 f"Vuln {vuln_id} → {status}")
    return jsonify({"success": True})

@app.route("/analyze/update_llm", methods=["POST"])
@login_required
def update_llm():
    vuln_id    = request.form.get("vuln_id")
    summary    = request.form.get("llm_summary", "").strip()
    remediation= request.form.get("llm_remediation", "").strip()
    update_enrichment_llm(vuln_id, summary, remediation)
    log_activity(session["User_ID"], "LLM Edit", f"Vuln {vuln_id}")
    return jsonify({"success": True})

@app.route("/analyze/chat", methods=["POST"])
@login_required
def analyze_chat():
    uid      = session["User_ID"]
    scan_id  = request.form.get("scan_id")
    message  = request.form.get("message", "").strip()

    if not message or not scan_id:
        return jsonify({"reply": "Missing message or scan."})

    scan = get_scan(int(scan_id))
    if not scan or scan["User_ID"] != uid:
        return jsonify({"reply": "Scan not found."})

    conn = get_conn()
    vulns = [dict(r) for r in conn.execute(
        """SELECT v.CVE, v.CVSS, v.CWE, v.Severity, v.Risk_Score, v.Host, v.Port,
                  e.EPSS_Score, e.KEV_Flag, e.LLM_Summary, e.LLM_Remediation
           FROM Vulnerabilities v
           LEFT JOIN Enrichment e ON v.Vuln_ID = e.Vuln_ID
           WHERE v.Scan_ID=? AND v.User_ID=?
           ORDER BY v.Risk_Score DESC LIMIT 10""",
        (scan_id, uid)
    ).fetchall()]
    conn.close()

    vuln_ctx = "\n".join(
        f"- {v.get('CVE') or 'N/A'} | Severity {v.get('Severity')} | CVSS {v.get('CVSS')} | Risk {v.get('Risk_Score')}% | Host {v.get('Host')}"
        for v in vulns
    )

    context = f"""You are a cybersecurity analysis assistant for VulnIntel.
You help analysts summarize findings, explain risk, and suggest remediation priorities.

Scan context:
- Target: {scan['Target'] if scan else 'Unknown'}
- Tool: {scan['Tool'].upper() if scan else 'Unknown'}
- Criticality: {scan['Criticality'] if scan else 'Unknown'}
- Findings: {len(vulns)}

Top findings:
{vuln_ctx}

Analyst question: {message}

Respond with a concise but professional answer. Use bullets if helpful and call out the highest-priority issues first."""

    try:
        import requests as req
        ollama_url   = os.getenv("OLLAMA_URL", "http://localhost:11434/api/generate")
        ollama_model = os.getenv("OLLAMA_MODEL", "qwen1.5:2.5b")

        resp = req.post(
            ollama_url,
            json={"model": ollama_model, "prompt": context, "stream": False},
            timeout=90,
        )
        if resp.status_code != 200:
            return jsonify({"reply": f"Ollama returned status {resp.status_code}."})

        reply = resp.json().get("response", "No response from model.")
        reply = " ".join(reply.split())
        reply = reply.replace(". ", ".<br><br>", 2)

        log_activity(uid, "AI Chat", f"Analyze {scan_id}")
        return jsonify({"reply": reply})

    except Exception as e:
        return jsonify({"reply": f"Error: {str(e)} — is Ollama running?"})

# ── REPORTS ────────────────────────────────────────────────────────────────────

@app.route("/reports")
@login_required
def reports():
    uid      = session["User_ID"]
    scans    = get_scans_by_user(uid)
    existing = get_reports_by_user(uid)
    return render_template(
        "reports.html",
        scans   = [dict(s) for s in scans],
        reports = [dict(r) for r in existing],
    )


@app.route("/reports/generate", methods=["POST"])
@login_required
def generate_report():
    uid     = session["User_ID"]
    fmt     = request.form.get("format", "PDF")

    try:
        scan_id = int(request.form.get("scan_id"))
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid scan ID!"}), 400

    scan = get_scan(scan_id)
    if not scan:
        return jsonify({"error": "Scan not found!"}), 404
    if scan["User_ID"] != uid:
        return jsonify({"error": "Access denied!"}), 403

    vulns        = [dict(v) for v in get_vulns_by_scan(scan_id)]
    enriched     = [dict(e) for e in get_enrichments_by_scan(scan_id)]
    enrichment_map = {e["Vuln_ID"]: e for e in enriched}
    stats        = get_dashboard_stats(uid)

    from graph_engine import build_attack_graph, find_choke_point
    asset_map = {v["Host"]: scan["Criticality"] for v in vulns}
    graph_choke = find_choke_point(build_attack_graph(vulns, asset_map)) if vulns else None

    report_data = {
        "scan":            dict(scan),
        "vulns":           vulns,
        "enriched":        enriched,
        "enrichment_map":  enrichment_map,
        "stats":           stats,
        "analyst":         session["User_Name"],
        "generated_at":    datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"),
        "choke_point":     graph_choke,
    }

    try:
        html = render_template("report_template.html", **report_data)
    except Exception as e:
        return alert(f"Template error: {str(e)}", "/reports")

    report_dir  = "reports"
    os.makedirs(report_dir, exist_ok=True)
    timestamp   = datetime.utcnow().strftime("%Y%m%d%H%M%S")
    report_file = os.path.join(report_dir, f"report_{uid}_{scan_id}_{timestamp}.html")

    with open(report_file, "w", encoding="utf-8") as f:
        f.write(html)

    # If PDF requested, try weasyprint — fall back to HTML if unavailable
    pdf_file = None
    final_path = report_file
    title = f"VAPT Report — {scan['Target']} — {scan['Scanned_At'][:10]}"
    create_report(uid, scan_id, title, fmt, final_path)
    log_activity(uid, "Report Generated", f"Scan {scan_id} — {scan['Target']}")

    return redirect("/reports")


@app.route("/reports/preview/<int:report_id>")
@login_required
def preview_report(report_id):
    """Serves the HTML file directly into the preview iframe."""
    conn = get_conn()
    row  = conn.execute(
        "SELECT * FROM Reports WHERE Report_ID=? AND User_ID=?",
        (report_id, session["User_ID"])
    ).fetchone()
    conn.close()

    if not row:
        return "<p style='color:red;font-family:monospace;padding:20px;'>Report not found.</p>", 404

    path = row["Report_Path"]

    # Always serve the HTML version for preview
    # If we stored a PDF, look for the companion HTML
    if path and path.endswith(".pdf"):
        html_path = path.replace(".pdf", ".html")
        if os.path.exists(html_path):
            path = html_path

    if not path or not os.path.exists(path):
        return "<p style='color:red;font-family:monospace;padding:20px;'>Report file not found on disk.</p>", 404

    with open(path, "r", encoding="utf-8") as f:
        return f.read(), 200, {"Content-Type": "text/html; charset=utf-8"}


@app.route("/reports/download/<int:report_id>")
@login_required
def download_report(report_id):
    conn = get_conn()
    row  = conn.execute(
        "SELECT * FROM Reports WHERE Report_ID=? AND User_ID=?",
        (report_id, session["User_ID"])
    ).fetchone()
    conn.close()

    if not row:
        return alert("Error: Report not found!", "/reports")

    path = row["Report_Path"]
    fmt  = row["Format"]

    if not path or not os.path.exists(path):
        return alert("Error: Report file missing on disk!", "/reports")

    if fmt == "PDF":
        # Serve HTML with auto print dialog — user saves as PDF via browser
        with open(path, "r", encoding="utf-8") as f:
            content = f.read()
        # Inject print-on-load script
        content = content.replace(
            "</body>",
            "<script>window.onload = function(){ window.print(); }</script></body>"
        )
        return content, 200, {"Content-Type": "text/html; charset=utf-8"}
    else:
        return send_file(
            path,
            as_attachment=True,
            download_name=f"VulnIntel_Report_{report_id}.html",
            mimetype="text/html"
        )

@app.route("/reports/chat", methods=["POST"])
@login_required
def report_chat():
    """
    AI chat endpoint for the report assistant.
    Receives: report_id, message
    Fetches scan context from DB, sends to Ollama, returns JSON reply.
    """
    uid       = session["User_ID"]
    message   = request.form.get("message", "").strip()
    report_id = request.form.get("report_id")

    if not message or not report_id:
        return jsonify({"reply": "Missing message or report ID."})

    # Fetch the report row
    conn = get_conn()
    report_row = conn.execute(
        "SELECT * FROM Reports WHERE Report_ID=? AND User_ID=?",
        (report_id, uid)
    ).fetchone()
    conn.close()

    if not report_row:
        return jsonify({"reply": "Report not found."})

    scan_id = report_row["Scan_ID"]
    scan    = get_scan(scan_id)
    vulns   = [dict(v) for v in get_vulns_by_scan(scan_id)]
    stats   = get_dashboard_stats(uid)

    # Build a compact context string so the LLM knows what the report is about
    top_vulns = vulns[:8]   # send top 8 by risk score
    vuln_lines = "\n".join(
        f"- {v.get('CVE','N/A')} | CVSS {v.get('CVSS',0)} | "
        f"Severity {v.get('Severity','?')} | Risk {v.get('Risk_Score',0)}% | "
        f"Host {v.get('Host','?')} | CWE {v.get('CWE','?')}"
        for v in top_vulns
    )

    context = f"""You are a cybersecurity reporting assistant for VulnIntel.

Report context:
- Target: {scan['Target'] if scan else 'Unknown'}
- Tool: {scan['Tool'].upper() if scan else 'Unknown'}
- Asset Criticality: {scan['Criticality'] if scan else 'Unknown'}
- Scan Date: {scan['Scanned_At'][:10] if scan else 'Unknown'}
- Total Findings: {len(vulns)}
- Critical: {stats['critical_count']} | High: {stats['high_count']} | Medium: {stats['medium_count']} | Low: {stats['low_count']}
- Average Risk Score: {stats['average_risk']}%
- Highest CVSS: {stats['highest_cvss']}
- Most Common CWE: {stats['common_cwe']}

Top findings by risk:
{vuln_lines}

User request: {message}

Respond clearly and professionally. If rewriting a section, provide the full rewritten text ready to use."""

    # Call Ollama
    try:
        import requests as req
        ollama_url   = os.getenv("OLLAMA_URL", "http://localhost:11434/api/generate")
        ollama_model = os.getenv("OLLAMA_MODEL", "qwen1.5:2.5b")

        resp = req.post(
            ollama_url,
            json={"model": ollama_model, "prompt": context, "stream": False},
            timeout=90,
        )
        if resp.status_code != 200:
            return jsonify({"reply": f"Ollama returned status {resp.status_code}."})

        reply = resp.json().get("response", "No response from model.")
        # Clean up excessive whitespace
        reply = " ".join(reply.split())
        # Re-add paragraph breaks on sentence boundaries for readability
        reply = reply.replace(". ", ".<br><br>", 2)

        log_activity(uid, "AI Chat", f"Report {report_id}")
        return jsonify({"reply": reply})

    except Exception as e:
        return jsonify({"reply": f"Error: {str(e)} — is Ollama running?"})
    
# ── HISTORY ────────────────────────────────────────────────────────────────────

@app.route("/history")
@login_required
def history():
    uid   = session["User_ID"]
    scans = get_scans_by_user(uid)
    return render_template(
        "history.html",
        scans=[dict(s) for s in scans]
    )

# ── SETTINGS ───────────────────────────────────────────────────────────────────

@app.route("/settings")
@login_required
def settings():
    uid = session["User_ID"]
    user_settings = get_user_settings(uid)
    user = get_user(session["User_Name"])
    user_email = user["User_Email"] if user else None
    return render_template(
        "settings.html",
        username=session["User_Name"],
        user_settings=user_settings,
        user_email=user_email
    )
 
# ── DELETE ONE SCAN ─────────────────────────────────────────────────
 
@app.route("/scan/request_delete/<int:scan_id>", methods=["POST"])
@login_required
def request_delete_scan(scan_id):
    uid  = session["User_ID"]
    user = get_user(session["User_Name"])
    scan = get_scan(scan_id)
 
    if not scan or scan["User_ID"] != uid:
        return jsonify({"error": "Scan not found."}), 404
 
    ok, err = _send_otp(uid, user["User_Email"], user["User_Name"], "delete_scan")
    if not ok:
        return jsonify({"error": f"Could not send OTP: {err}"}), 500
 
    return jsonify({
        "success": True,
        "scan_name": f"{scan['Tool'].upper()} — {scan['Target']}",
        "message":   "OTP sent to your registered email."
    })
 
 
@app.route("/scan/confirm_delete/<int:scan_id>", methods=["POST"])
@login_required
def confirm_delete_scan(scan_id):
    uid  = session["User_ID"]
    otp  = request.form.get("otp", "").strip()
    scan = get_scan(scan_id)
 
    if not scan or scan["User_ID"] != uid:
        return jsonify({"error": "Scan not found."}), 404
    if not verify_otp(uid, otp, "delete_scan"):
        return jsonify({"error": "Invalid or expired OTP."}), 401
 
    deleted = delete_scan_cascade(scan_id, uid)
    log_activity(uid, "Scan Deleted", f"Scan {scan_id} — {scan['Target']}")
 
    # Also remove file from disk
    if scan["File_Name"]:
        fp = os.path.join(UPLOAD_FOLDER, scan["File_Name"])
        if os.path.exists(fp):
            os.remove(fp)
 
    return jsonify({"success": True, "deleted_rows": deleted})
 
 
# ── DELETE ALL SCANS ────────────────────────────────────
 
@app.route("/scan/request_delete_all", methods=["POST"])
@login_required
def request_delete_all():
    uid  = session["User_ID"]
    user = get_user(session["User_Name"])
 
    from database import get_conn
    conn = get_conn()
    count = conn.execute(
        "SELECT COUNT(*) FROM Scans WHERE User_ID=?", (uid,)
    ).fetchone()[0]
    conn.close()
 
    ok, err = _send_otp(uid, user["User_Email"], user["User_Name"], "delete_all")
    if not ok:
        return jsonify({"error": f"Could not send OTP: {err}"}), 500
 
    return jsonify({
        "success": True,
        "scan_count": count,
        "message":    f"OTP sent. {count} scan(s) will be deleted."
    })
 
 
@app.route("/scan/confirm_delete_all", methods=["POST"])
@login_required
def confirm_delete_all():
    uid      = session["User_ID"]
    otp      = request.form.get("otp", "").strip()
    password = request.form.get("password", "")
    user     = get_user(session["User_Name"])
 
    # Factor 1: OTP
    if not verify_otp(uid, otp, "delete_all"):
        return jsonify({"error": "Invalid or expired OTP."}), 401
 
    # Factor 2: Password
    if not bcrypt.checkpw(password.encode(), user["User_Password"].encode()):
        return jsonify({"error": "Incorrect password."}), 401
 
    delete_all_scans_for_user(uid)
    log_activity(uid, "All Scans Deleted", "User confirmed 2FA deletion of all scans")
    return jsonify({"success": True})
 

@app.route("/scan/verify/<int:scan_id>", methods=["POST"])
@login_required
def verify_scan(scan_id):
    uid = session["User_ID"]
    scan = get_scan(scan_id)
    if not scan or scan["User_ID"] != uid:
        return jsonify({"error": "Scan not found."}), 404

    prior_scans = [s for s in get_scans_by_user(uid)
                   if s["Target"] == scan["Target"] and s["Scan_ID"] != scan_id
                   and s["Scanned_At"] < scan["Scanned_At"]]
    if not prior_scans:
        return jsonify({"error": "No previous scan for this target to compare against."}), 404

    previous_scan = sorted(prior_scans, key=lambda s: s["Scanned_At"])[-1]
    result = compare_scans(scan_id, previous_scan["Scan_ID"])
    result["compared_to_scan_id"] = previous_scan["Scan_ID"]

    save_scan_comparison(uid, scan_id, previous_scan["Scan_ID"], len(result["fixed"]), len(result["new"]), result["risk_delta"])
    log_activity(uid, "Scan Verified", f"Scan {scan_id} vs {previous_scan['Scan_ID']}")
    return jsonify(result)

@app.route("/dashboard/posture_trend")
@login_required
def posture_trend():
    return jsonify({"trend": get_posture_trend(session["User_ID"])})

@app.route("/scan/attack_graph/<int:scan_id>")
@login_required
def attack_graph(scan_id):
    uid = session["User_ID"]
    scan = get_scan(scan_id)
    if not scan or scan["User_ID"] != uid:
        return jsonify({"error": "Scan not found."}), 404

    vulns = [dict(v) for v in get_vulns_by_scan(scan_id)]
    if not vulns:
        return jsonify({"error": "No findings to graph."}), 404

    asset_map = {v["Host"]: scan["Criticality"] for v in vulns}
    G = build_attack_graph(vulns, asset_map)
    choke = find_choke_point(G)
    return jsonify(graph_to_json(G, choke))
 
# ── DELETE ACCOUNT ───────────────────────────────────────────────────────
 
@app.route("/account/request_delete", methods=["POST"])
@login_required
def request_delete_account():
    uid  = session["User_ID"]
    user = get_user(session["User_Name"])
    ok, err = _send_otp(uid, user["User_Email"], user["User_Name"], "delete_account")
    if not ok:
        return jsonify({"error": f"Could not send OTP: {err}"}), 500
    return jsonify({"success": True, "message": "OTP sent to your email."})
 
 
@app.route("/account/confirm_delete", methods=["POST"])
@login_required
def confirm_delete_account():
    uid      = session["User_ID"]
    otp      = request.form.get("otp", "").strip()
    password = request.form.get("password", "")
    user     = get_user(session["User_Name"])
 
    if not verify_otp(uid, otp, "delete_account"):
        return jsonify({"error": "Invalid or expired OTP."}), 401
    if not bcrypt.checkpw(password.encode(), user["User_Password"].encode()):
        return jsonify({"error": "Incorrect password."}), 401
 
    log_activity(uid, "Account Deleted", f"User {user['User_Name']} self-deleted")
    delete_user_account(uid)
    session.clear()
    return jsonify({"success": True, "redirect": "/"})
 
 
# ── CHANGE PASSWORD ─────────────────────────────────────────────────
 
@app.route("/settings/request_password_change", methods=["POST"])
@login_required
def request_password_change():
    uid       = session["User_ID"]
    user      = get_user(session["User_Name"])
    use_recovery = request.form.get("use_recovery") == "true"
    settings     = get_user_settings(uid)
 
    email = settings.get("Recovery_Email") if use_recovery else user["User_Email"]
    if not email:
        return jsonify({"error": "No recovery email set."}), 400
 
    ok, err = _send_otp(uid, email, user["User_Name"], "change_password")
    if not ok:
        return jsonify({"error": f"Could not send OTP: {err}"}), 500
    return jsonify({"success": True, "sent_to": email[:3] + "***"})
 
 
@app.route("/settings/confirm_password_change", methods=["POST"])
@login_required
def confirm_password_change():
    uid         = session["User_ID"]
    otp         = request.form.get("otp", "").strip()
    new_password= request.form.get("new_password", "")
    confirm_pwd = request.form.get("confirm_password", "")
    user        = get_user(session["User_Name"])
 
    if not verify_otp(uid, otp, "change_password"):
        return jsonify({"error": "Invalid or expired OTP."}), 401
    if new_password != confirm_pwd:
        return jsonify({"error": "Passwords do not match."}), 400
    if len(new_password) < 10:
        return jsonify({"error": "Password must be at least 10 characters."}), 400
 
    hashed = bcrypt.hashpw(new_password.encode(), bcrypt.gensalt()).decode()
    update_user_password(uid, hashed)
    send_email(user["User_Email"], "VulnIntel — Password Changed", password_changed_email(user["User_Name"]))
    log_activity(uid, "Password Changed", "OTP-verified password change")
    return jsonify({"success": True})
 
 
# ── CHANGE EMAIL ────────────────────────────────────────────────────
 
@app.route("/settings/request_email_change", methods=["POST"])
@login_required
def request_email_change():
    uid  = session["User_ID"]
    user = get_user(session["User_Name"])
    ok, err = _send_otp(uid, user["User_Email"], user["User_Name"], "change_email")
    if not ok:
        return jsonify({"error": f"Could not send OTP: {err}"}), 500
    return jsonify({"success": True})
 
 
@app.route("/settings/confirm_email_change", methods=["POST"])
@login_required
def confirm_email_change():
    uid       = session["User_ID"]
    otp       = request.form.get("otp", "").strip()
    new_email = request.form.get("new_email", "").strip()
 
    if not verify_otp(uid, otp, "change_email"):
        return jsonify({"error": "Invalid or expired OTP."}), 401
    if not new_email or "@" not in new_email:
        return jsonify({"error": "Invalid email address."}), 400
 
    from database import get_email
    if get_email(new_email):
        return jsonify({"error": "Email already in use."}), 400
 
    update_user_email(uid, new_email)
    log_activity(uid, "Email Changed", f"New email: {new_email}")
    return jsonify({"success": True})
 
 
# ── SETTINGS SAVE (recovery email, monthly digest, ollama config) ──────────────
 
@app.route("/settings/save", methods=["POST"])
@login_required
def save_settings():
    uid = session["User_ID"]
    upsert_user_settings(
        user_id        = uid,
        recovery_email = request.form.get("recovery_email") or None,
        monthly_digest = 1 if request.form.get("monthly_digest") == "on" else 0,
        ollama_model   = request.form.get("ollama_model") or None,
        ollama_url     = request.form.get("ollama_url")   or None,
    )
    log_activity(uid, "Settings Saved")
    return jsonify({"success": True})
 
@app.route("/settings/refresh_kev", methods=["POST"])
@login_required
def refresh_kev():
    from enrichment import load_kev, KEV_CACHE
    if os.path.exists(KEV_CACHE):
        os.remove(KEV_CACHE)
    kev_set = load_kev()
    return jsonify({"success": True, "count": len(kev_set)})
 
# ── MONTHLY REPORT ─────────────────────────────────────────────────────────────
 
@app.route("/reports/monthly", methods=["POST"])
@login_required
def send_monthly_report():
    uid  = session["User_ID"]
    user = get_user(session["User_Name"])
 
    try:
        year  = int(request.form.get("year",  datetime.utcnow().year))
        month = int(request.form.get("month", datetime.utcnow().month))
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid year/month."}), 400
 
    stats, top_vulns = get_monthly_stats(uid, year, month)
    month_label = datetime(year, month, 1).strftime("%B %Y")
 
    # AI summary for the month
    ai_summary = ""
    try:
        settings     = get_user_settings(uid)
        ollama_url   = settings.get("Ollama_URL",   os.getenv("OLLAMA_URL",   "http://localhost:11434/api/generate"))
        ollama_model = settings.get("Ollama_Model", os.getenv("OLLAMA_MODEL", "mistral"))
 
        prompt = f"""You are a cybersecurity reporting assistant.
Write a 3-sentence monthly security digest for a penetration tester.
Month: {month_label}
Scans performed: {stats['total_scans']}
Total findings: {stats['total_vulns']} (Critical: {stats['critical']}, High: {stats['high']}, Medium: {stats['medium']})
Resolved: {stats['resolved']} | Avg risk: {stats['avg_risk']}%
Focus on: overall security posture, what was achieved, what still needs attention."""
 
        resp = req.post(ollama_url,
                        json={"model": ollama_model, "prompt": prompt, "stream": False},
                        timeout=60)
        if resp.status_code == 200:
            ai_summary = resp.json().get("response", "").strip()
    except Exception as e:
        ai_summary = f"AI summary unavailable: {e}"
 
    settings  = get_user_settings(uid)
    email_to  = settings.get("Recovery_Email") or user["User_Email"]
    html      = monthly_report_email(user["User_Name"], month_label, stats, top_vulns, ai_summary)
    ok, err   = send_email(email_to, f"VulnIntel Monthly Digest — {month_label}", html)
 
    if not ok:
        return jsonify({"error": f"Email failed: {err}"}), 500
 
    log_activity(uid, "Monthly Report Sent", f"{month_label} → {email_to}")
    return jsonify({"success": True, "sent_to": email_to})
 
 
# ── DAILY EXPORT ───────────────────────────────────────────────────────────────
 
@app.route("/export/daily")
@login_required
def export_daily():
    """Returns JSON of all scans and findings from today."""
    uid   = session["User_ID"]
    today = datetime.utcnow().strftime("%Y-%m-%d")
    conn  = get_conn()
 
    scans = [dict(r) for r in conn.execute(
        "SELECT * FROM Scans WHERE User_ID=? AND Scanned_At LIKE ?",
        (uid, f"{today}%")
    ).fetchall()]
 
    for s in scans:
        s["vulnerabilities"] = [dict(v) for v in conn.execute(
            "SELECT * FROM Vulnerabilities WHERE Scan_ID=? ORDER BY Risk_Score DESC",
            (s["Scan_ID"],)
        ).fetchall()]
 
    conn.close()
 
    data = {
        "export_date": today,
        "analyst":     session["User_Name"],
        "scan_count":  len(scans),
        "scans":       scans
    }
 
    import json, io
    buf = io.BytesIO(json.dumps(data, indent=2, default=str).encode())
    buf.seek(0)
    return send_file(buf, as_attachment=True,
                     download_name=f"VulnIntel_Export_{today}.json",
                     mimetype="application/json")
 
 
# ── ALERTS — PRIORITY PAGE ─────────────────────────────────────────────────────
 
@app.route("/alerts")
@login_required
def alerts():
    uid     = session["User_ID"]
    scan_id = request.args.get("scan_id")
    scans   = get_scans_by_user(uid)
    selected_scan = None
 
    if not scan_id and scans:
        scan_id = scans[0]["Scan_ID"]
 
    if scan_id:
        selected_scan = get_scan(int(scan_id))
        conn  = get_conn()
        alert_vulns = [dict(r) for r in conn.execute(
            """SELECT v.*, e.KEV_Flag, e.EPSS_Score, e.LLM_Summary, e.LLM_Remediation
               FROM Vulnerabilities v
               LEFT JOIN Enrichment e ON v.Vuln_ID = e.Vuln_ID
               WHERE v.Scan_ID=? AND v.User_ID=? AND v.Status != 'Resolved'
               ORDER BY v.Risk_Score DESC""",
            (int(scan_id), uid)
        ).fetchall()]
        alert_vulns = filter_display_vulns(alert_vulns)
        conn.close()
        for alert in alert_vulns:
            alert["risk_class"] = get_risk_class(alert.get("Risk_Score"))
    else:
        alert_vulns = []
 
    return render_template(
        "alerts.html",
        alerts        = alert_vulns,
        scans         = [dict(s) for s in scans],
        selected_scan = dict(selected_scan) if selected_scan else None,
        current_scan_id = int(scan_id) if scan_id else None,
    )
 
 
# ── ALERTS AI CHAT ─────────────────────────────────────────────────────────────
 
@app.route("/alerts/chat", methods=["POST"])
@login_required
def alerts_chat():
    uid     = session["User_ID"]
    scan_id = request.form.get("scan_id")
    message = request.form.get("message", "").strip()
 
    if not message or not scan_id:
        return jsonify({"reply": "Missing message or scan."})
 
    conn = get_conn()
    vulns = [dict(r) for r in conn.execute(
        """SELECT v.CVE, v.CVSS, v.CWE, v.Severity, v.Risk_Score, v.Host,
                  e.EPSS_Score, e.KEV_Flag, e.LLM_Summary, e.LLM_Remediation
           FROM Vulnerabilities v
           LEFT JOIN Enrichment e ON v.Vuln_ID = e.Vuln_ID
           WHERE v.Scan_ID=? AND v.User_ID=? AND v.Status!='Resolved'
           ORDER BY v.Risk_Score DESC LIMIT 15""",
        (scan_id, uid)
    ).fetchall()]
    vulns = filter_display_vulns(vulns)
    conn.close()
 
    scan     = get_scan(int(scan_id))
    vuln_ctx = "\n".join(
        f"- {v['CVE'] or 'N/A'} | {v['Severity']} | CVSS {v['CVSS']} | "
        f"EPSS {round((v['EPSS_Score'] or 0)*100,1)}% | "
        f"KEV {'YES' if v['KEV_Flag'] else 'NO'} | Risk {v['Risk_Score']}% | {v['Host']}"
        for v in vulns
    )
 
    system_ctx = f"""You are a cybersecurity threat analyst assistant for VulnIntel.
You MUST give detailed, structured, point-by-point answers.
Use numbered lists, tables, and clear headers in your response.
Never give vague answers. Always prioritize by risk score and KEV status.
 
Scan context:
- Target: {scan['Target'] if scan else 'Unknown'}
- Tool: {scan['Tool'].upper() if scan else 'Unknown'}
- Asset Criticality: {scan['Criticality'] if scan else 'Unknown'}
- Unresolved findings ({len(vulns)}):
{vuln_ctx}
 
Analyst question: {message}
 
Format your answer with:
1. Direct answer to the question
2. Priority ranking if relevant (numbered list)
3. Specific remediation steps where applicable
4. Risk context (CVSS/EPSS/KEV significance)
Be thorough and professional."""
 
    try:
        settings     = get_user_settings(uid)
        ollama_url   = settings.get("Ollama_URL",   os.getenv("OLLAMA_URL",   "http://localhost:11434/api/generate"))
        ollama_model = settings.get("Ollama_Model", os.getenv("OLLAMA_MODEL", "mistral"))
 
        resp = req.post(ollama_url,
                        json={"model": ollama_model, "prompt": system_ctx, "stream": False},
                        timeout=120)
        if resp.status_code != 200:
            return jsonify({"reply": f"Ollama error {resp.status_code}."})
 
        reply = resp.json().get("response", "").strip()
        log_activity(uid, "Alerts Chat", f"Scan {scan_id}")
        return jsonify({"reply": reply})
    except Exception as e:
        return jsonify({"reply": f"Error: {e} — is Ollama running?"})

# ── COPLIOT CHAT FEATURE ────────────────────────────────────────────────────────────────

@app.route("/copilot/chat", methods=["POST"])
@login_required
def copilot_chat():
    uid = session["User_ID"]
    message = request.form.get("message","").strip()
    conn = get_conn()
    vulns = [dict(r) for r in conn.execute(
        """SELECT v.CVE, v.Severity, v.Risk_Score, v.Host, e.EPSS_Score, e.KEV_Flag
           FROM Vulnerabilities v LEFT JOIN Enrichment e ON v.Vuln_ID=e.Vuln_ID
           WHERE v.User_ID=? AND v.Status!='Resolved' ORDER BY v.Risk_Score DESC LIMIT 30""", (uid,))]
    conn.close()
    ctx = "\n".join(f"- {v['CVE']} | {v['Severity']} | Risk {v['Risk_Score']}% | {v['Host']}" for v in vulns)
    prompt = f"You are VulnIntel's local security copilot. User's active findings:\n{ctx}\n\nQuestion: {message}\nAnswer concisely, reference specific CVEs."
    resp = req.post(os.getenv("OLLAMA_URL","http://localhost:11434/api/generate"),
                     json={"model": os.getenv("OLLAMA_MODEL","mistral"), "prompt": prompt, "stream": False}, timeout=60)
    return jsonify({"reply": resp.json().get("response","No response.") if resp.status_code==200 else "Ollama unavailable."})

@app.route("/analyze/get_note")
@login_required
def get_note():
    vuln_id = request.args.get("vuln_id")
    return jsonify({"note": get_vuln_note(vuln_id)})

@app.route("/analyze/save_note", methods=["POST"])
@login_required
def save_note():
    vuln_id = request.form.get("vuln_id")
    note = request.form.get("note", "")
    save_vuln_note(vuln_id, session["User_ID"], note)
    return jsonify({"success": True})

@app.route("/analyze/parser_verification")
@login_required
def parser_verification():
    scan_id = request.args.get("scan_id")
    if not scan_id:
        return jsonify({"error": "scan_id required"}), 400
    report = get_parser_verification(int(scan_id))
    return jsonify(report or {"error": "No verification report for this scan."})

from services.threat_intel_service import preview_package, import_package
from database import get_active_package, get_package_history, get_import_history, get_intel_stats

def _intel_watcher_loop():
    """Purely local filesystem poll every 24h — checks updates/ for a new package.
    Never opens a network socket. Safe to run inside the Flask process."""
    import time as _time
    while True:
        _time.sleep(24 * 60 * 60)
        try:
            active = get_active_package()
            ThreatIntelImporter().check_and_import(current_version=active.get("Version") if active else None)
        except Exception as e:
            print(f"[intel-auto-import] periodic check failed: {e}")

threading.Thread(target=_intel_watcher_loop, daemon=True).start()

@app.route("/api/intel/status")
@login_required
def api_intel_status():
    """Read-only status feed for the intel.html dashboard. No file uploads here —
    packages only ever enter via the updates/ auto-import pipeline."""
    from updater.import_package import ThreatIntelImporter

    active = get_active_package()
    last_failure = ThreatIntelImporter.get_last_failure()

    if not active:
        return jsonify({"installed": False, "lastFailedImport": last_failure})

    datasets = json.loads(active.get("Datasets_JSON") or "[]")
    imported_at = active.get("Imported_At")
    age_str = None
    imported_dt = None
    if imported_at:
        try:
            imported_dt = datetime.strptime(imported_at, "%Y-%m-%d %H:%M:%S")
            delta = datetime.utcnow() - imported_dt
            hrs = int(delta.total_seconds() // 3600)
            age_str = f"{hrs} hours" if hrs < 48 else f"{hrs // 24} days"
        except Exception:
            age_str = None

    next_expected = None
    generated_str = active.get("Created_Date")
    if generated_str:
        try:
            generated_dt = datetime.fromisoformat(generated_str.replace("Z", "+00:00"))
            next_expected = (generated_dt + timedelta(hours=24)).isoformat()
        except Exception:
            next_expected = None

    return jsonify({
        "installed": True,
        "version": active.get("Version"),
        "buildNumber": active.get("Build_Number"),
        "packageHash": active.get("Package_Hash"),
        "generated": active.get("Created_Date"),
        "generatedBy": active.get("Generated_By"),
        "imported": imported_at,
        "packageAge": age_str,
        "lastVerifiedAt": imported_at,
        "nextExpectedUpdate": next_expected,
        "signatureVerified": bool(active.get("Signature_Verified")),
        "sha256Verified": bool(active.get("SHA256_Verified")),
        "recordCount": active.get("Record_Count"),
        "datasets": datasets,
        "history": get_import_history(session["User_ID"], limit=10),
        "lastFailedImport": last_failure,
    })

@app.route("/intel")
@login_required
def intel_page():
    return render_template("intel.html",
        active=get_active_package(),
        history=get_import_history(session["User_ID"]),
        stats=get_intel_stats())

@app.route("/intel/preview", methods=["POST"])
@login_required
def intel_preview():
    file = request.files.get("pack_file")
    if not file or not file.filename.endswith(".zip"):
        return jsonify({"error": "Upload a .zip threat intelligence pack."}), 400
    path = os.path.join(UPLOAD_FOLDER, f"preview_{session['User_ID']}.zip")
    file.save(path)
    try:
        result = preview_package(path)
        return jsonify({"success": True, **result})
    except Exception as e:
        return jsonify({"error": str(e)}), 400

@app.route("/intel/confirm_import", methods=["POST"])
@login_required
def intel_confirm_import():
    path = os.path.join(UPLOAD_FOLDER, f"preview_{session['User_ID']}.zip")
    if not os.path.exists(path):
        return jsonify({"error": "No pending package — re-upload."}), 400
    try:
        result = import_package(path, session["User_ID"])
        log_activity(session["User_ID"], "Threat Intel Imported", f"{result['package_name']} — {result['imported']} records")
        return jsonify({"success": True, **result})
    except Exception as e:
        return jsonify({"error": str(e)}), 400
    finally:
        os.remove(path)

@app.route("/analyze/scan_completeness")
@login_required
def scan_completeness_route():
    scan_id = request.args.get("scan_id")
    if not scan_id:
        return jsonify({"error": "scan_id required"}), 400
    report = get_scan_completeness(int(scan_id))
    return jsonify(report or {"error": "No completeness report for this scan."})

from services.correlation_engine import build_host_profiles, deduplicate_cross_scanner

@app.route("/analyze/correlation")
@login_required
def correlation_view():
    scan_id = request.args.get("scan_id")
    if not scan_id:
        return jsonify({"error": "scan_id required"}), 400
    profiles = build_host_profiles(int(scan_id))
    return jsonify({"profiles": profiles})

@app.route("/analyze/deduplicate", methods=["POST"])
@login_required
def deduplicate_route():
    scan_id = request.form.get("scan_id")
    if not scan_id:
        return jsonify({"error": "scan_id required"}), 400
    count = deduplicate_cross_scanner(int(scan_id))
    log_activity(session["User_ID"], "Cross-Scanner Dedup", f"Scan {scan_id}: {count} duplicates flagged")
    return jsonify({"success": True, "duplicates_flagged": count})

from services.root_cause_engine import cluster_by_root_cause

@app.route("/analyze/root_causes")
@login_required
def root_causes_route():
    scan_id = request.args.get("scan_id")
    if not scan_id:
        return jsonify({"error": "scan_id required"}), 400
    clusters = cluster_by_root_cause(int(scan_id))
    return jsonify({"clusters": clusters})

from services.asset_engine import get_all_assets, get_asset_detail

@app.route("/assets")
@login_required
def assets_page():
    uid = session["User_ID"]
    assets = get_all_assets(uid)
    return render_template("assets.html", assets=assets)

@app.route("/assets/detail")
@login_required
def asset_detail_route():
    host = request.args.get("host")
    if not host:
        return jsonify({"error": "host required"}), 400
    detail = get_asset_detail(session["User_ID"], host)
    return jsonify(detail)

from services.remediation_engine import estimate_fix_impact, rank_all_fixes

@app.route("/analyze/fix_impact")
@login_required
def fix_impact_route():
    scan_id = request.args.get("scan_id")
    cause_id = request.args.get("cause_id")
    if not scan_id or not cause_id:
        return jsonify({"error": "scan_id and cause_id required"}), 400
    return jsonify(estimate_fix_impact(int(scan_id), cause_id=cause_id))

@app.route("/analyze/fix_ranking")
@login_required
def fix_ranking_route():
    scan_id = request.args.get("scan_id")
    if not scan_id:
        return jsonify({"error": "scan_id required"}), 400
    return jsonify({"ranking": rank_all_fixes(int(scan_id))})

# ── ENTRY POINT ────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    app.run(debug=True)