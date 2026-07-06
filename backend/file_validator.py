"""
file_validator.py
Validates uploaded scan files by checking:
1. File extension (.xml or .json only)
2. Content signatures (first ~20 lines) to detect tool type
3. Returns (ok, detected_tool, error_message)
"""

import json
import xml.etree.ElementTree as ET

ALLOWED_EXTENSIONS = {".xml", ".json"}

# ── CONTENT SIGNATURES ─────────────────────────────────────────────────────────

def detect_tool_from_content(filepath):
    """
    Reads first portion of file and returns detected tool name or None.
    Checks XML root tag and key attributes, or JSON top-level keys.
    """
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            head = f.read(4096)
    except Exception:
        return None, "Could not read file."

    # ── JSON detection ──
    if filepath.endswith(".json") or head.strip().startswith("{") or head.strip().startswith("["):
        try:
            data = json.loads(head + "}" * 5)  # partial parse attempt
        except Exception:
            # Try a known-key check on raw text
            pass
        if '"site"' in head and '"alerts"' in head:
            return "zap", None
        if '"vulnerabilities"' in head and '"cveID"' in head:
            return "cisa_kev_json", "That looks like a CISA KEV catalog file, not a scan output."
        if '"issues"' in head or '"severity"' in head:
            return "burp", None
        return None, "Could not identify tool from JSON content. Expected ZAP or Burp JSON."

    # ── XML detection ──
    try:
        tree = ET.fromstring(head.encode("utf-8", errors="ignore"))
        tag = tree.tag.lower()
    except ET.ParseError:
        # Try raw string matching as fallback
        tag = ""

    tag_lower   = head[:500].lower()
    root_search = head[:200]

    if "nmaprun" in tag or "<nmaprun" in tag_lower:
        return "nmap", None
    if "owaspzapreport" in tag or "owaspzapreport" in tag_lower or "<OWASPZAPReport" in root_search:
        return "zap", None
    if "<issues" in root_search or "<issue>" in tag_lower:
        return "burp", None
    if "sqlmapoutput" in tag_lower or "sqlmap" in tag_lower:
        return "sqlmap", None
    if "niktooutput" in tag_lower or "<niktoscan" in tag_lower:
        return "nikto", None
    if "openvasreport" in tag_lower or "<report" in tag_lower and "openvas" in tag_lower:
        return "openvas", None

    return None, "Could not identify scanning tool from file content."


def validate_upload(filepath, filename, declared_tool):
    """
    Full validation pipeline.
    declared_tool: what the user selected in the form (nmap/zap/burp/other)
    Returns: (valid: bool, error: str or None, detected_tool: str or None)
    """
    import os
    ext = os.path.splitext(filename)[1].lower()

    # 1. Extension check
    if ext not in ALLOWED_EXTENSIONS:
        return False, f"Invalid file type '{ext}'. Only .xml and .json are accepted.", None

    # 2. Content detection
    detected, detect_error = detect_tool_from_content(filepath)

    if detect_error:
        return False, detect_error, None

    # 3. Tool mismatch check
    SUPPORTED = {"nmap", "zap", "burp", "sqlmap", "nikto", "openvas"}

    if declared_tool != "other" and detected and detected != declared_tool:
        friendly = {
            "nmap":    "Nmap",
            "zap":     "OWASP ZAP",
            "burp":    "Burp Suite",
            "sqlmap":  "SQLMap",
            "nikto":   "Nikto",
            "openvas": "OpenVAS",
        }
        got  = friendly.get(detected, detected.upper())
        want = friendly.get(declared_tool, declared_tool.upper())
        return False, f"Tool mismatch: You selected {want} but the file looks like {got} output.", detected

    if detected not in SUPPORTED and declared_tool != "other":
        return False, "Unrecognised file content. Please upload a valid Nmap, ZAP, Burp, SQLMap, Nikto, or OpenVAS scan output.", detected

    return True, None, detected or declared_tool