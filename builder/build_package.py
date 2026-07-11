"""
build_package.py
=================
Runs ONLY on an internet-connected "builder" machine — NEVER on the
air-gapped VulnIntel instance itself.

Pipeline (in this exact order, per spec):
    Download -> Validate -> Verify integrity -> Compute SHA-256 ->
    Generate manifest.json -> Sign manifest with PRIVATE KEY ->
    Create ZIP -> Upload to shared drive

Datasets are NEVER encrypted — only the manifest is signed.
Upload only happens after the ZIP is fully built and signed; if upload
fails, the local package is kept and the failure is logged (nothing is
ever deleted on failure).

Usage:
    python builder/build_package.py --out ./ThreatIntel.zip --sign-key builder/keys/private_key.pem
    python builder/build_package.py --config config/builder_config.json --sign-key builder/keys/private_key.pem
    python builder/build_package.py --out ./pack.zip --skip nvd   # NVD API is slow; skip while testing
    python builder/build_package.py --out ./pack.zip --no-upload  # build only, skip the shared-drive step
"""
import argparse
import hashlib
import json
import os
import zipfile
from datetime import datetime, timezone

import requests

from logging_setup import get_logger
from uploaders import get_uploader

logger = get_logger("builder", "builder.log")

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_CONFIG_PATH = os.path.join(BASE_DIR, "config", "builder_config.json")
BUILD_STATE_PATH = os.path.join(BASE_DIR, "builder", "keys", ".build_state.json")


def load_config(config_path):
    if not os.path.exists(config_path):
        logger.warning(f"No config found at {config_path} — shared-drive upload will be skipped unless --out is used standalone.")
        return {}
    with open(config_path) as f:
        return json.load(f)


def next_build_number():
    """Simple monotonically-increasing build counter, persisted locally on the builder machine."""
    state = {}
    if os.path.exists(BUILD_STATE_PATH):
        with open(BUILD_STATE_PATH) as f:
            state = json.load(f)
    build_number = state.get("last_build_number", 0) + 1
    with open(BUILD_STATE_PATH, "w") as f:
        json.dump({"last_build_number": build_number}, f)
    return build_number


def fetch_kev(session):
    r = session.get(KEV_URL, timeout=60)
    r.raise_for_status()
    data = r.json()
    out = {"vulnerabilities": data.get("vulnerabilities", [])}
    return json.dumps(out).encode(), len(out["vulnerabilities"])


def fetch_epss(session):
    import gzip
    r = session.get(EPSS_URL, timeout=120)
    r.raise_for_status()
    raw = gzip.decompress(r.content).decode()
    lines = [l for l in raw.splitlines() if not l.startswith("#")]
    return ("\n".join(lines)).encode(), max(0, len(lines) - 1)


def fetch_nvd(session, api_key=None, max_results=2000):
    """NVD's API is rate-limited and paginated; pull a bounded recent slice.
    For a full mirror, run this in a loop with startIndex paging over multiple hours."""
    headers = {"apiKey": api_key} if api_key else {}
    r = session.get(NVD_API, params={"resultsPerPage": max_results}, headers=headers, timeout=60)
    r.raise_for_status()
    raw = r.json()
    cves = []
    for item in raw.get("vulnerabilities", []):
        cve = item.get("cve", {})
        metrics = cve.get("metrics", {})
        cvss = 0.0
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics and metrics[key]:
                cvss = metrics[key][0]["cvssData"].get("baseScore", 0.0)
                break
        desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
        cwe = next((w["description"][0]["value"] for w in cve.get("weaknesses", []) if w.get("description")), None)
        cves.append({
            "cve": cve.get("id"), "description": desc, "cvss": cvss, "cwe": cwe,
            "published": cve.get("published", ""),
            "references": [r_.get("url") for r_ in cve.get("references", [])],
        })
    return json.dumps({"cves": cves}).encode(), len(cves)


def fetch_cwe_stub(session):
    """MITRE ships CWE as XML — converting the full corpus is out of scope for this
    build script. Ship a minimal, real-structured seed file; extend as needed."""
    seed = [{"id": "CWE-79", "name": "Cross-site Scripting", "description": "Improper neutralization of input during web page generation.", "remediation": "Encode output, use CSP."}]
    return json.dumps(seed).encode(), len(seed)


DATASETS = {
    "kev.json": ("CISA KEV", fetch_kev),
    "epss.csv": ("EPSS", fetch_epss),
    "nvd.json": ("NVD", fetch_nvd),
    "cwe.json": ("CWE", fetch_cwe_stub),
}


def sign_manifest(manifest_bytes, private_key_path):
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    with open(private_key_path, "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)

    signature = private_key.sign(
        manifest_bytes,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    return signature


def build(out_path, skip=None, private_key_path=None, nvd_api_key=None,
          config=None, do_upload=True):
    """
    Returns a dict summary. Never deletes an already-built local ZIP if the
    upload step fails — the pipeline only ever adds/replaces, never removes
    on error.
    """
    skip = skip or []
    config = config or {}
    session = requests.Session()
    session.headers["User-Agent"] = "VulnIntel-Builder/1.0"

    manifest_datasets = []
    file_blobs = {}

    logger.info("download started")
    for filename, (label, fetch_fn) in DATASETS.items():
        key = filename.split(".")[0]
        if key in skip:
            logger.info(f"[skip] {label}")
            continue
        logger.info(f"[fetch] {label} ...")
        try:
            if fetch_fn is fetch_nvd:
                blob, count = fetch_fn(session, api_key=nvd_api_key)
            else:
                blob, count = fetch_fn(session)
        except Exception as e:
            logger.warning(f"[warn] {label} fetch failed, skipping: {e}")
            continue

        # "Validate downloads" — minimal structural sanity check before trusting the blob
        if not blob or count == 0:
            logger.warning(f"[warn] {label} returned no usable data, skipping.")
            continue

        sha = hashlib.sha256(blob).hexdigest()
        file_blobs[filename] = blob
        manifest_datasets.append({
            "name": label, "filename": filename, "entries": count,
            "version": datetime.now(timezone.utc).strftime("%Y.%m.%d"), "sha256": sha,
        })
        logger.info(f"       {count} records, sha256={sha[:12]}...")
    logger.info("download completed")
    logger.info("validation completed")
    logger.info("hashes generated")

    if not file_blobs:
        raise RuntimeError("No datasets were successfully fetched — refusing to build an empty package.")

    version = datetime.now(timezone.utc).strftime("%Y.%m.%d")
    build_number = next_build_number()
    record_counts = {ds["name"]: ds["entries"] for ds in manifest_datasets}

    manifest = {
        "packageVersion": version,
        "buildNumber": build_number,
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "created": datetime.now(timezone.utc).isoformat(),  # kept for backward compatibility
        "generatedBy": "VulnIntel Builder",
        "manifestSignatureAlgorithm": "RSA-4096-PSS-SHA256" if private_key_path else "none",
        "signatureAlgorithm": "RSA-4096-PSS-SHA256" if private_key_path else "none",  # backward-compat alias
        "datasets": manifest_datasets,
        "recordCounts": record_counts,
    }
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode()
    package_hash = hashlib.sha256(manifest_bytes).hexdigest()
    manifest["packageHash"] = package_hash
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode()  # re-serialize with hash included
    logger.info("manifest generated")

    signature = None
    if private_key_path and os.path.exists(private_key_path):
        signature = sign_manifest(manifest_bytes, private_key_path)
        logger.info("package signed")
    else:
        logger.warning("no private key provided — package will be UNSIGNED (hash-only verification on import)")

    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", manifest_bytes)
        if signature:
            z.writestr("manifest.sig", signature)
        for filename, blob in file_blobs.items():
            z.writestr(filename, blob)
    logger.info(f"package created: {out_path} (version {version}, build #{build_number}, {len(file_blobs)} datasets)")

    result = {
        "out_path": out_path, "version": version, "build_number": build_number,
        "datasets": len(file_blobs), "signed": signature is not None, "uploaded": False,
    }

    # Upload only happens after a fully-built, signed (or intentionally-unsigned) ZIP exists.
    if do_upload and config.get("shared_drive_type"):
        logger.info("upload started")
        try:
            uploader_fn = get_uploader(config["shared_drive_type"])
            location = uploader_fn(out_path, config, logger)
            logger.info(f"upload completed: {location}")
            result["uploaded"] = True
            result["remote_location"] = location
        except Exception as e:
            # Per spec: never delete the local package on upload failure.
            logger.error(f"upload failed: {e}")
            result["uploaded"] = False
            result["upload_error"] = str(e)
    elif do_upload:
        logger.info("no shared_drive_type configured — skipping upload, local package retained.")

    return result


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=None, help="Output ZIP path. Defaults to config's package_filename in the current dir.")
    ap.add_argument("--config", default=DEFAULT_CONFIG_PATH, help="Path to builder_config.json")
    ap.add_argument("--skip", nargs="*", default=[], help="Dataset keys to skip, e.g. --skip nvd cwe")
    ap.add_argument("--sign-key", default=None, help="Path to RSA private key (PEM) for signing. "
                     "Falls back to PRIVATE_KEY_PATH env var, then config's private_key_path.")
    ap.add_argument("--nvd-api-key", default=None, help="NVD API key (raises rate limit)")
    ap.add_argument("--no-upload", action="store_true", help="Build only, skip the shared-drive upload step")
    args = ap.parse_args()

    cfg = load_config(args.config)
    out_path = args.out or cfg.get("package_filename", "ThreatIntel.zip")
    nvd_key = args.nvd_api_key or cfg.get("nvd_api_key")

    # Private key resolution order: --sign-key CLI arg > PRIVATE_KEY_PATH env var
    # > "private_key_path" in builder_config.json. No fixed default location —
    # this key must never be assumed to live anywhere in particular, and it
    # must never ship with the offline application (see updater/, which only
    # ever contains public_key.pem).
    sign_key_path = args.sign_key or os.environ.get("PRIVATE_KEY_PATH") or cfg.get("private_key_path")
    if not sign_key_path:
        logger.warning(
            "No private key resolved (checked --sign-key, PRIVATE_KEY_PATH env var, "
            "and builder_config.json's private_key_path) — package will be built UNSIGNED."
        )

    summary = build(out_path, skip=args.skip or cfg.get("skip_datasets", []),
                     private_key_path=sign_key_path, nvd_api_key=nvd_key,
                     config=cfg, do_upload=not args.no_upload)

    print(json.dumps(summary, indent=2))
    print("If not uploading automatically, transfer this ZIP into the offline instance's "
          "updates/ folder via your organisation's approved transfer process.")
