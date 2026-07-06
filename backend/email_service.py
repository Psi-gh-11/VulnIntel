"""
email_service.py
Handles: OTP generation, email sending, HTML email templates.
Add to .env:
    MAIL_HOST=smtp.gmail.com
    MAIL_PORT=587
    MAIL_USER=your_system_email@gmail.com
    MAIL_PASS=your_app_password        (Gmail → Security → App Passwords)
    MAIL_FROM=VulnIntel Security <your_system_email@gmail.com>
"""

import smtplib
import random
import string
import os
from dotenv import load_dotenv
load_dotenv()

from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from datetime import datetime

MAIL_HOST = os.getenv("MAIL_HOST", "smtp.gmail.com")
MAIL_PORT = int(os.getenv("MAIL_PORT", 587))
MAIL_USER = os.getenv("MAIL_USER", "")
MAIL_PASS = os.getenv("MAIL_PASS", "")
MAIL_FROM = os.getenv("MAIL_FROM", "VulnIntel Security <no-reply@vulnintel.local>")

# ── OTP GENERATOR ──────────────────────────────────────────────────────────────

def generate_otp(length=6):
    return "".join(random.choices(string.digits, k=length))

# ── CORE SENDER ────────────────────────────────────────────────────────────────

def send_email(to_addr, subject, html_body):
    """Returns (True, None) on success or (False, error_string) on failure."""
    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"]    = MAIL_FROM
        msg["To"]      = to_addr
        msg.attach(MIMEText(html_body, "html"))

        with smtplib.SMTP(MAIL_HOST, MAIL_PORT) as server:
            server.ehlo()
            server.starttls()
            server.login(MAIL_USER, MAIL_PASS)
            server.sendmail(MAIL_USER, to_addr, msg.as_string())

        return True, None
    except Exception as e:
        print(f"[Email] Error: {e}")
        return False, str(e)

# ── HTML BASE TEMPLATE ─────────────────────────────────────────────────────────

def _base(title, content_html, subtitle=""):
    now = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>{title}</title>
</head>
<body style="margin:0;padding:0;background:#0B1020;font-family:'Courier New',monospace;">
<table width="100%" cellpadding="0" cellspacing="0" style="background:#0B1020;padding:40px 20px;">
  <tr><td align="center">
    <table width="600" cellpadding="0" cellspacing="0" style="background:#111827;border:2px solid #04ffab;border-radius:4px;overflow:hidden;">
      <!-- Header -->
      <tr><td style="background:#0B1020;border-bottom:2px solid #04ffab;padding:30px 40px;">
        <table width="100%"><tr>
          <td style="color:#04ffab;font-size:22px;font-weight:bold;letter-spacing:2px;">&#x1F41E; VulnIntel</td>
          <td align="right" style="color:rgba(41,223,255,0.5);font-size:11px;">{now}</td>
        </tr></table>
        {"<p style='color:#29dfff;font-size:13px;margin:10px 0 0 0;'>"+subtitle+"</p>" if subtitle else ""}
      </td></tr>
      <!-- Body -->
      <tr><td style="padding:35px 40px;">{content_html}</td></tr>
      <!-- Footer -->
      <tr><td style="background:#0B1020;border-top:1px solid rgba(4,255,171,0.2);padding:20px 40px;text-align:center;">
        <p style="color:rgba(41,223,255,0.4);font-size:10px;margin:0;">
          &copy; 2026 VulnIntel &bull; Dev: Prachi Shankar Inamdar &bull; Maint: BEL &bull; All Rights Reserved
        </p>
        <p style="color:rgba(41,223,255,0.3);font-size:10px;margin:6px 0 0 0;">
          This is an automated message. Do not reply.
        </p>
      </td></tr>
    </table>
  </td></tr>
</table>
</body>
</html>"""

# ── EMAIL TEMPLATES ────────────────────────────────────────────────────────────

def otp_email(username, otp, purpose="action", expires_min=5):
    purpose_map = {
        "delete_scan":    ("Delete Scan",      "#ff8c00", "You have requested to delete a scan."),
        "delete_all":     ("Delete All Scans", "#ff4444", "You have requested to delete ALL your scan data. This cannot be undone."),
        "delete_account": ("Delete Account",   "#ff4444", "You have requested to permanently delete your VulnIntel account."),
        "change_password":("Change Password",  "#ffb300", "A password change was requested for your account."),
        "change_email":   ("Change Email",     "#ffb300", "An email address change was requested."),
    }
    label, color, desc = purpose_map.get(purpose, ("Security Action", "#04ffab", "A security action was requested."))

    content = f"""
<p style="color:#29dfff;font-size:14px;margin:0 0 20px 0;">Hello, <strong style="color:#04ffab;">{username}</strong></p>
<div style="background:rgba({_hex_to_rgb(color)},0.1);border:1px solid {color};padding:20px;margin-bottom:25px;">
  <p style="color:{color};font-size:13px;margin:0 0 8px 0;font-weight:bold;">&#x26A0; {label} Requested</p>
  <p style="color:#29dfff;font-size:12px;margin:0;">{desc}</p>
</div>
<p style="color:#29dfff;font-size:13px;margin:0 0 15px 0;">Your One-Time Password:</p>
<div style="background:#0B1020;border:2px solid #04ffab;padding:25px;text-align:center;margin-bottom:20px;border-radius:2px;">
  <span style="color:#04ffab;font-size:36px;letter-spacing:12px;font-weight:bold;">{otp}</span>
</div>
<p style="color:rgba(41,223,255,0.6);font-size:12px;margin:0 0 8px 0;">
  &#x23F1; This OTP expires in <strong style="color:#ffb300;">{expires_min} minutes</strong>.
</p>
<p style="color:rgba(41,223,255,0.5);font-size:11px;margin:0;">
  If you did not request this, please ignore this email and contact your administrator immediately.
</p>"""
    return _base(f"VulnIntel — {label} OTP", content, f"Security verification for {username}")

def password_changed_email(username):
    content = f"""
<p style="color:#29dfff;font-size:14px;margin:0 0 20px 0;">Hello, <strong style="color:#04ffab;">{username}</strong></p>
<div style="background:rgba(4,255,171,0.08);border:1px solid #04ffab;padding:20px;margin-bottom:20px;">
  <p style="color:#04ffab;font-size:13px;margin:0 0 8px 0;font-weight:bold;">&#x2705; Password Changed Successfully</p>
  <p style="color:#29dfff;font-size:12px;margin:0;">Your VulnIntel account password has been updated. If you did not make this change, contact your administrator immediately.</p>
</div>
<p style="color:rgba(41,223,255,0.5);font-size:11px;margin:0;">Changed at: {datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")}</p>"""
    return _base("VulnIntel — Password Changed", content)

def monthly_report_email(username, month_label, stats, top_vulns, ai_summary):
    vuln_rows = ""
    for v in top_vulns[:10]:
        color = "#ff4444" if v.get("Severity") == "Critical" else \
                "#ff8c00" if v.get("Severity") == "High" else \
                "#ffb300" if v.get("Severity") == "Medium" else "#04ffab"
        vuln_rows += f"""<tr>
          <td style="color:#29dfff;padding:8px 12px;border-bottom:1px solid rgba(4,255,171,0.1);font-size:11px;">{v.get("CVE","N/A")}</td>
          <td style="color:{color};padding:8px 12px;border-bottom:1px solid rgba(4,255,171,0.1);font-size:11px;font-weight:bold;">{v.get("Severity","?")}</td>
          <td style="color:#04ffab;padding:8px 12px;border-bottom:1px solid rgba(4,255,171,0.1);font-size:11px;">{v.get("Risk_Score",0)}%</td>
          <td style="color:#29dfff;padding:8px 12px;border-bottom:1px solid rgba(4,255,171,0.1);font-size:11px;">{v.get("Status","?")}</td>
        </tr>"""

    content = f"""
<p style="color:#29dfff;font-size:14px;margin:0 0 20px 0;">Hello, <strong style="color:#04ffab;">{username}</strong></p>
<p style="color:#29dfff;font-size:13px;margin:0 0 20px 0;">Here is your VulnIntel security digest for <strong style="color:#04ffab;">{month_label}</strong>.</p>

<table width="100%" cellpadding="0" cellspacing="0" style="margin-bottom:25px;">
  <tr>
    <td style="background:#0B1020;border:1px solid rgba(255,68,68,0.5);padding:15px;text-align:center;width:25%;">
      <div style="color:#ff4444;font-size:28px;font-weight:bold;">{stats.get("critical",0)}</div>
      <div style="color:rgba(41,223,255,0.6);font-size:10px;">CRITICAL</div>
    </td>
    <td style="background:#0B1020;border:1px solid rgba(255,140,0,0.5);padding:15px;text-align:center;width:25%;">
      <div style="color:#ff8c00;font-size:28px;font-weight:bold;">{stats.get("high",0)}</div>
      <div style="color:rgba(41,223,255,0.6);font-size:10px;">HIGH</div>
    </td>
    <td style="background:#0B1020;border:1px solid rgba(255,179,0,0.5);padding:15px;text-align:center;width:25%;">
      <div style="color:#ffb300;font-size:28px;font-weight:bold;">{stats.get("medium",0)}</div>
      <div style="color:rgba(41,223,255,0.6);font-size:10px;">MEDIUM</div>
    </td>
    <td style="background:#0B1020;border:1px solid rgba(4,255,171,0.5);padding:15px;text-align:center;width:25%;">
      <div style="color:#04ffab;font-size:28px;font-weight:bold;">{stats.get("resolved",0)}</div>
      <div style="color:rgba(41,223,255,0.6);font-size:10px;">RESOLVED</div>
    </td>
  </tr>
</table>

<p style="color:#04ffab;font-size:12px;font-weight:bold;margin:0 0 10px 0;">Additional Stats</p>
<table width="100%" cellpadding="0" cellspacing="0" style="background:#0B1020;border:1px solid rgba(4,255,171,0.2);margin-bottom:25px;">
  <tr>
    <td style="color:#29dfff;padding:8px 12px;font-size:12px;border-bottom:1px solid rgba(4,255,171,0.1);">Total Scans</td>
    <td style="color:#04ffab;padding:8px 12px;font-size:12px;border-bottom:1px solid rgba(4,255,171,0.1);text-align:right;font-weight:bold;">{stats.get("total_scans",0)}</td>
  </tr>
  <tr>
    <td style="color:#29dfff;padding:8px 12px;font-size:12px;border-bottom:1px solid rgba(4,255,171,0.1);">Total Findings</td>
    <td style="color:#04ffab;padding:8px 12px;font-size:12px;border-bottom:1px solid rgba(4,255,171,0.1);text-align:right;font-weight:bold;">{stats.get("total_vulns",0)}</td>
  </tr>
  <tr>
    <td style="color:#29dfff;padding:8px 12px;font-size:12px;border-bottom:1px solid rgba(4,255,171,0.1);">False Positives</td>
    <td style="color:#04ffab;padding:8px 12px;font-size:12px;border-bottom:1px solid rgba(4,255,171,0.1);text-align:right;">{stats.get("false_positives",0)}</td>
  </tr>
  <tr>
    <td style="color:#29dfff;padding:8px 12px;font-size:12px;">Average Risk Score</td>
    <td style="color:#ff8c00;padding:8px 12px;font-size:12px;text-align:right;font-weight:bold;">{stats.get("avg_risk",0)}%</td>
  </tr>
</table>

<p style="color:#04ffab;font-size:12px;font-weight:bold;margin:0 0 10px 0;">Top Findings This Month</p>
<table width="100%" cellpadding="0" cellspacing="0" style="background:#0B1020;border:1px solid rgba(4,255,171,0.2);margin-bottom:25px;">
  <tr>
    <th style="color:#04ffab;padding:10px 12px;font-size:11px;border-bottom:1px solid #04ffab;text-align:left;">CVE</th>
    <th style="color:#04ffab;padding:10px 12px;font-size:11px;border-bottom:1px solid #04ffab;text-align:left;">Severity</th>
    <th style="color:#04ffab;padding:10px 12px;font-size:11px;border-bottom:1px solid #04ffab;text-align:left;">Risk</th>
    <th style="color:#04ffab;padding:10px 12px;font-size:11px;border-bottom:1px solid #04ffab;text-align:left;">Status</th>
  </tr>
  {vuln_rows}
</table>

<p style="color:#04ffab;font-size:12px;font-weight:bold;margin:0 0 10px 0;">AI Security Digest</p>
<div style="background:rgba(4,255,171,0.05);border-left:3px solid #04ffab;padding:15px 20px;margin-bottom:0;">
  <p style="color:#29dfff;font-size:12px;margin:0;line-height:1.8;">{ai_summary or "No AI summary available for this period."}</p>
</div>"""
    return _base(f"VulnIntel Monthly Digest — {month_label}", content, f"Security report for {username}")

def _hex_to_rgb(hex_color):
    h = hex_color.lstrip("#")
    return ",".join(str(int(h[i:i+2], 16)) for i in (0, 2, 4))