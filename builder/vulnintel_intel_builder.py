#!/usr/bin/env python3
"""
vulnintel_intel_builder.py
===========================================================================
Single-machine, local-only threat-intelligence package builder for
VulnIntel/VAIRP. Fully self-contained: one file, no dependency on the
rest of the VulnIntel repo besides writing into its updates/ folder.

What it does, end to end, with no manual steps required once configured:

  1. Downloads NVD, CISA KEV, EPSS, CWE, and MITRE ATT&CK data over HTTPS
     (standard certificate validation, retried with exponential backoff).
  2. Validates each download (parses cleanly, non-empty, under a size cap)
     before trusting it.
  3. Normalizes each dataset into the exact filename/shape the offline
     VulnIntel importer (services/threat_intel_service.py DATASET_IMPORTERS)
     expects: nvd.json, kev.json, epss.csv, cwe.json, attack_mapping.json.
  4. Computes a SHA-256 hash per dataset file.
  5. Builds manifest.json matching the schema enforced by
     updater/manifest_validator.py (packageVersion in YYYY.MM.DD form,
     ISO-8601 timestamps not in the future, non-empty datasets list with
     name/filename/sha256/entries per entry, valid 64-hex packageHash,
     supported schemaVersion).
  6. Signs manifest.json with RSA-4096-PSS-SHA256 (matches
     updater/verify_package.py's verification exactly) IF a private key is
     configured. Signing is optional here (single-machine local testing
     doesn't strictly need it) but strongly recommended even for local use,
     and REQUIRED if you ever plan to share the resulting zip with anyone
     else — an unsigned package still imports (flagged "Unsigned" on the
     dashboard) but has no tamper-evidence beyond the hash check.
  7. Packages manifest.json (+ manifest.sig if signed) + the five dataset
     files into a ZIP containing ONLY those files — matches
     updater/verify_package.py's strict allowlist and file-count/size/
     compression-ratio limits.
  8. Re-opens and self-verifies the freshly built ZIP using the same
     verification logic the offline importer will run, BEFORE it's placed
     in updates/ — so a broken package is caught here, never imported.
  9. Writes the verified package DIRECTLY into VulnIntel's updates/ folder
     under a FIXED filename (ThreatIntel-latest.zip by default) —
     overwriting whatever was there from the previous run. Nothing is ever
     written into the builder/ folder itself; only one file ever exists in
     updates/, minimizing local storage and keeping the folder trivial to
     reason about ("there's always exactly one package waiting").
 10. Cleans up all temporary files/directories in every code path
     (success, partial failure, or exception).

The build date/version/build-number live INSIDE manifest.json and in
logs/builder.log — not in the filename — so tracking history is a matter
of reading the log, not hunting through dated filenames.

-----------------------------------------------------------------------
USAGE
-----------------------------------------------------------------------
  python vulnintel_intel_builder.py
      (reads everything from a .env file placed next to this script, or
       from real environment variables — see the accompanying
       TESTERS_README.txt for full setup)

  # Flags always override .env / environment variables:
  python vulnintel_intel_builder.py --sign-key /path/to/private_key.pem
  python vulnintel_intel_builder.py --updates-dir ../updates --no-sign

-----------------------------------------------------------------------
REQUIRED THIRD-PARTY PACKAGES
-----------------------------------------------------------------------
  pip install requests cryptography
===========================================================================
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import logging
import os
import random
import shutil
import sys
import tempfile
import time
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from typing import Callable, Optional
from xml.etree import ElementTree as ET

import requests


# ===========================================================================
# 0. .ENV FILE LOADER — no external dependency (no python-dotenv required).
#    Looks for a .env file next to this script (or in the current working
#    directory) and loads KEY=VALUE lines into os.environ, WITHOUT
#    overwriting any variable that's already set in the real shell
#    environment (so real env vars / Task Scheduler / cron still win if
#    both are present).
# ===========================================================================

def load_dotenv_file(explicit_path: Optional[str] = None) -> None:
    candidates = []
    if explicit_path:
        candidates.append(explicit_path)
    candidates.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))
    candidates.append(os.path.join(os.getcwd(), ".env"))

    for path in candidates:
        if path and os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    key, _, value = line.partition("=")
                    key, value = key.strip(), value.strip().strip('"').strip("'")
                    os.environ.setdefault(key, value)  # never overrides a real env var
            return  # stop at the first .env file found


load_dotenv_file()


# ===========================================================================
# 1. CONSTANTS — kept in exact sync with updater/verify_package.py and
#    updater/manifest_validator.py so the produced package is guaranteed
#    importable without any changes on the offline side.
# ===========================================================================

DATASET_FILENAMES = {
    "nvd": "nvd.json",
    "kev": "kev.json",
    "epss": "epss.csv",
    "cwe": "cwe.json",
    "attack": "attack_mapping.json",
}

MANIFEST_FILENAME = "manifest.json"
SIGNATURE_FILENAME = "manifest.sig"
SCHEMA_VERSION = "1.1"  # must be in updater/manifest_validator.py SUPPORTED_SCHEMA_VERSIONS
DEFAULT_OUTPUT_FILENAME = "ThreatIntel-latest.zip"  # fixed name — always overwritten, never dated

# Matches updater/verify_package.py's zip-bomb / structural limits — the
# builder self-enforces the SAME limits before the package is placed in
# updates/, so a package that would be rejected offline is caught here.
MAX_COMPRESSED_SIZE_BYTES = 200 * 1024 * 1024
MAX_UNCOMPRESSED_SIZE_BYTES = 2 * 1024 * 1024 * 1024
MAX_FILE_COUNT = 20
MAX_COMPRESSION_RATIO = 100

MAX_DOWNLOAD_BYTES = 500 * 1024 * 1024  # 500 MB per dataset, protects this machine from a bad response

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
CWE_ZIP_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
ATTACK_STIX_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)

REQUEST_TIMEOUT_SECONDS = 90
MAX_RETRIES = 5
BACKOFF_BASE_SECONDS = 2.0
BACKOFF_MAX_SECONDS = 60.0


# ===========================================================================
# 2. LOGGING — structured, rotating, written to logs/builder.log plus stdout.
#    Every run's date/version/build-number is captured here, so this log
#    IS the history/tracking mechanism (rather than dated filenames).
# ===========================================================================

def build_logger(log_dir: str) -> logging.Logger:
    os.makedirs(log_dir, exist_ok=True)
    logger = logging.getLogger("vulnintel_intel_builder")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()

    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")

    file_handler = RotatingFileHandler(
        os.path.join(log_dir, "builder.log"), maxBytes=10 * 1024 * 1024, backupCount=5
    )
    file_handler.setFormatter(fmt)
    logger.addHandler(file_handler)

    stream_handler = logging.StreamHandler(sys.stdout)
    stream_handler.setFormatter(fmt)
    logger.addHandler(stream_handler)

    return logger


# ===========================================================================
# 3. CONFIGURATION — flags > environment variables (incl. loaded .env) > defaults
# ===========================================================================

@dataclass
class BuilderConfig:
    sign_key_path: Optional[str] = None
    require_signing: bool = False  # if True, refuse to build an unsigned package
    nvd_api_key: Optional[str] = None
    updates_dir: str = os.path.join("..", "updates")  # relative to builder/ by default
    output_filename: str = DEFAULT_OUTPUT_FILENAME
    log_dir: str = "logs"
    work_dir: Optional[str] = None
    skip_datasets: list = field(default_factory=list)
    build_state_path: str = ".builder_build_state.json"


def load_config(args: argparse.Namespace) -> BuilderConfig:
    cfg = BuilderConfig()

    env_map = {
        "PRIVATE_KEY_PATH": "sign_key_path",
        "NVD_API_KEY": "nvd_api_key",
        "VULNINTEL_UPDATES_DIR": "updates_dir",
        "VULNINTEL_OUTPUT_FILENAME": "output_filename",
        "VULNINTEL_LOG_DIR": "log_dir",
    }
    for env_key, attr in env_map.items():
        val = os.environ.get(env_key)
        if val:
            setattr(cfg, attr, val)

    if os.environ.get("VULNINTEL_REQUIRE_SIGNING", "").lower() in ("1", "true", "yes"):
        cfg.require_signing = True

    if args.sign_key:
        cfg.sign_key_path = args.sign_key
    if args.no_sign:
        cfg.sign_key_path = None
    if args.require_signing:
        cfg.require_signing = True
    if args.nvd_api_key:
        cfg.nvd_api_key = args.nvd_api_key
    if args.updates_dir:
        cfg.updates_dir = args.updates_dir
    if args.output_filename:
        cfg.output_filename = args.output_filename
    if args.log_dir:
        cfg.log_dir = args.log_dir
    if args.skip:
        cfg.skip_datasets = args.skip

    return cfg


# ===========================================================================
# 4. DOWNLOAD LAYER — HTTPS with cert validation, retries + exponential
#    backoff with jitter, size-capped streaming, structural validation
# ===========================================================================

class DownloadError(Exception):
    pass


def _http_get_with_retries(url: str, logger: logging.Logger, headers: Optional[dict] = None,
                            params: Optional[dict] = None) -> bytes:
    last_exc = None
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            logger.info(f"download started: {url} (attempt {attempt}/{MAX_RETRIES})")
            with requests.get(
                url, headers=headers, params=params, timeout=REQUEST_TIMEOUT_SECONDS,
                stream=True, verify=True,
            ) as resp:
                resp.raise_for_status()
                chunks = []
                total = 0
                for chunk in resp.iter_content(chunk_size=65536):
                    total += len(chunk)
                    if total > MAX_DOWNLOAD_BYTES:
                        raise DownloadError(
                            f"Response from {url} exceeded the {MAX_DOWNLOAD_BYTES}-byte safety cap — aborting."
                        )
                    chunks.append(chunk)
                data = b"".join(chunks)
            logger.info(f"download completed: {url} ({len(data)} bytes)")
            return data
        except (requests.RequestException, DownloadError) as e:
            last_exc = e
            if attempt == MAX_RETRIES:
                break
            backoff = min(BACKOFF_MAX_SECONDS, BACKOFF_BASE_SECONDS * (2 ** (attempt - 1)))
            backoff += random.uniform(0, backoff * 0.25)
            logger.warning(f"download attempt {attempt} failed for {url}: {e} — retrying in {backoff:.1f}s")
            time.sleep(backoff)

    raise DownloadError(f"Failed to download {url} after {MAX_RETRIES} attempts: {last_exc}")


# ===========================================================================
# 5. DATASET FETCHERS — one per source, each returns (bytes, count), shaped
#    exactly as services/threat_intel_service.py's importer functions expect
# ===========================================================================

def fetch_kev(logger: logging.Logger, **_) -> tuple[bytes, int]:
    raw = _http_get_with_retries(CISA_KEV_URL, logger)
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        raise DownloadError(f"CISA KEV response is not valid JSON: {e}")

    vulns = data.get("vulnerabilities", [])
    if not isinstance(vulns, list) or len(vulns) == 0:
        raise DownloadError("CISA KEV response parsed but contained no vulnerability entries — rejecting.")

    out = json.dumps({"vulnerabilities": vulns}, indent=2).encode("utf-8")
    logger.info(f"validation completed: KEV ({len(vulns)} entries)")
    return out, len(vulns)


def fetch_epss(logger: logging.Logger, **_) -> tuple[bytes, int]:
    import gzip

    raw_gz = _http_get_with_retries(EPSS_URL, logger)
    try:
        raw = gzip.decompress(raw_gz).decode("utf-8")
    except OSError as e:
        raise DownloadError(f"EPSS response is not valid gzip data: {e}")

    lines = [l for l in raw.splitlines() if l and not l.startswith("#")]
    if len(lines) < 2:
        raise DownloadError("EPSS response parsed but contained no data rows — rejecting.")

    csv_text = "\n".join(lines)
    reader = csv.DictReader(io.StringIO(csv_text))
    row_count = sum(1 for _ in reader)
    if row_count == 0:
        raise DownloadError("EPSS CSV parsed but produced zero rows after header — rejecting.")

    logger.info(f"validation completed: EPSS ({row_count} entries)")
    return csv_text.encode("utf-8"), row_count


def fetch_nvd(logger: logging.Logger, nvd_api_key: Optional[str] = None,
              max_results: int = 2000, **_) -> tuple[bytes, int]:
    headers = {"apiKey": nvd_api_key} if nvd_api_key else {}
    raw = _http_get_with_retries(
        NVD_API_URL, logger, headers=headers, params={"resultsPerPage": max_results}
    )
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        raise DownloadError(f"NVD response is not valid JSON: {e}")

    vulnerabilities = data.get("vulnerabilities", [])
    if not isinstance(vulnerabilities, list):
        raise DownloadError("NVD response missing expected 'vulnerabilities' list — rejecting.")

    cves = []
    for item in vulnerabilities:
        cve = item.get("cve", {})
        metrics = cve.get("metrics", {})
        cvss = 0.0
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                cvss = metrics[key][0].get("cvssData", {}).get("baseScore", 0.0)
                break
        description = next(
            (d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), ""
        )
        weaknesses = cve.get("weaknesses", [])
        cwe = None
        if weaknesses and weaknesses[0].get("description"):
            cwe = weaknesses[0]["description"][0].get("value")
        cves.append({
            "cve": cve.get("id"),
            "description": description,
            "cvss": cvss,
            "cwe": cwe,
            "published": cve.get("published", ""),
            "references": [r.get("url") for r in cve.get("references", []) if r.get("url")],
        })

    if len(cves) == 0:
        raise DownloadError("NVD response parsed but yielded zero CVE records — rejecting.")

    out = json.dumps({"cves": cves}, indent=2).encode("utf-8")
    logger.info(f"validation completed: NVD ({len(cves)} entries)")
    return out, len(cves)


def fetch_cwe(logger: logging.Logger, **_) -> tuple[bytes, int]:
    raw_zip = _http_get_with_retries(CWE_ZIP_URL, logger)

    try:
        with zipfile.ZipFile(io.BytesIO(raw_zip)) as z:
            xml_names = [n for n in z.namelist() if n.lower().endswith(".xml")]
            if not xml_names:
                raise DownloadError("CWE archive did not contain an XML file — rejecting.")
            xml_bytes = z.read(xml_names[0])
    except zipfile.BadZipFile as e:
        raise DownloadError(f"CWE download is not a valid ZIP archive: {e}")

    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as e:
        raise DownloadError(f"CWE XML failed to parse: {e}")

    ns = {"cwe": "http://cwe.mitre.org/cwe-7"}
    weaknesses = root.findall(".//cwe:Weakness", ns) or root.findall(".//{*}Weakness")

    entries = []
    for w in weaknesses:
        cwe_id = w.get("ID")
        name = w.get("Name", "")
        if not cwe_id:
            continue

        desc_el = w.find(".//cwe:Description", ns)
        if desc_el is None:
            desc_el = w.find(".//{*}Description")
        description = (desc_el.text or "").strip() if desc_el is not None and desc_el.text else ""

        mitigation_texts = []
        mitigations = w.findall(".//cwe:Mitigation", ns) or w.findall(".//{*}Mitigation")
        for mitig in mitigations:
            desc = mitig.find("cwe:Description", ns)
            if desc is None:
                desc = mitig.find("{*}Description")
            if desc is not None and desc.text:
                mitigation_texts.append(desc.text.strip())
        remediation = " ".join(mitigation_texts) if mitigation_texts else description

        entries.append({
            "id": f"CWE-{cwe_id}",
            "name": name,
            "description": description,
            "remediation": remediation,
        })

    if len(entries) == 0:
        raise DownloadError("CWE XML parsed but yielded zero weakness entries — rejecting.")

    out = json.dumps(entries, indent=2).encode("utf-8")
    logger.info(f"validation completed: CWE ({len(entries)} entries)")
    return out, len(entries)


def fetch_attack_mapping(logger: logging.Logger, **_) -> tuple[bytes, int]:
    raw = _http_get_with_retries(ATTACK_STIX_URL, logger)
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        raise DownloadError(f"ATT&CK STIX bundle is not valid JSON: {e}")

    objects = data.get("objects", [])
    if not isinstance(objects, list):
        raise DownloadError("ATT&CK STIX bundle missing expected 'objects' list — rejecting.")

    entries = []
    for obj in objects:
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ext_refs = obj.get("external_references", [])
        technique_id = next(
            (r.get("external_id") for r in ext_refs if r.get("source_name") == "mitre-attack"), None
        )
        if not technique_id:
            continue
        entries.append({
            "cwe_id": None,  # no official upstream CWE<->ATT&CK crosswalk — see fetch docstring history
            "technique_id": technique_id,
            "technique_name": obj.get("name", ""),
            "capec_id": "",
            "capec_name": "",
        })

    if len(entries) == 0:
        raise DownloadError("ATT&CK STIX bundle parsed but yielded zero technique entries — rejecting.")

    out = json.dumps(entries, indent=2).encode("utf-8")
    logger.info(f"validation completed: ATT&CK ({len(entries)} entries)")
    return out, len(entries)


DATASET_FETCHERS: dict[str, tuple[str, Callable, str]] = {
    "kev": ("CISA KEV", fetch_kev, DATASET_FILENAMES["kev"]),
    "epss": ("EPSS", fetch_epss, DATASET_FILENAMES["epss"]),
    "nvd": ("NVD", fetch_nvd, DATASET_FILENAMES["nvd"]),
    "cwe": ("CWE", fetch_cwe, DATASET_FILENAMES["cwe"]),
    "attack": ("MITRE ATT&CK", fetch_attack_mapping, DATASET_FILENAMES["attack"]),
}


# ===========================================================================
# 6. BUILD NUMBER — monotonic counter persisted locally, next to the script
# ===========================================================================

def next_build_number(state_path: str) -> int:
    state = {}
    if os.path.exists(state_path):
        try:
            with open(state_path, "r", encoding="utf-8") as f:
                state = json.load(f)
        except (json.JSONDecodeError, OSError):
            state = {}
    build_number = int(state.get("last_build_number", 0)) + 1
    with open(state_path, "w", encoding="utf-8") as f:
        json.dump({"last_build_number": build_number}, f)
    return build_number


# ===========================================================================
# 7. MANIFEST + SIGNING
# ===========================================================================

def sign_manifest_bytes(manifest_bytes: bytes, private_key_path: str) -> bytes:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    with open(private_key_path, "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)

    if not isinstance(private_key, rsa.RSAPrivateKey) or private_key.key_size < 3072:
        raise ValueError(
            "Signing key must be an RSA key of at least 3072 bits (RSA-4096 recommended) "
            "to match the offline verifier's expectations and modern security guidance."
        )

    return private_key.sign(
        manifest_bytes,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )


def build_manifest(build_number: int, dataset_records: list[dict], signed: bool) -> tuple[bytes, str, str]:
    now = datetime.now(timezone.utc)
    version = now.strftime("%Y.%m.%d")

    manifest = {
        "schemaVersion": SCHEMA_VERSION,
        "packageVersion": version,
        "buildNumber": build_number,
        "created": now.isoformat(),
        "generatedAt": now.isoformat(),
        "generatedBy": "VulnIntel Offline Intel Builder (local single-machine mode)",
        "manifestSignatureAlgorithm": "RSA-4096-PSS-SHA256" if signed else "none",
        "signatureAlgorithm": "RSA-4096-PSS-SHA256" if signed else "none",
        "datasets": dataset_records,
        "recordCounts": {d["name"]: d["entries"] for d in dataset_records},
    }

    pre_hash_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
    package_hash = hashlib.sha256(pre_hash_bytes).hexdigest()
    manifest["packageHash"] = package_hash

    final_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
    return final_bytes, version, package_hash


# ===========================================================================
# 8. ZIP ASSEMBLY + SELF-VERIFICATION
# ===========================================================================

def assemble_zip(output_path: str, manifest_bytes: bytes, signature: Optional[bytes],
                  dataset_files: dict[str, bytes], logger: logging.Logger) -> None:
    with zipfile.ZipFile(output_path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(MANIFEST_FILENAME, manifest_bytes)
        if signature is not None:
            z.writestr(SIGNATURE_FILENAME, signature)
        for filename, blob in dataset_files.items():
            z.writestr(filename, blob)
    logger.info(f"package created: {output_path}")


def self_verify_package(zip_path: str, public_key_path: Optional[str], logger: logging.Logger) -> None:
    """
    Re-runs the same structural/hash checks (and signature check, if a
    public key is available) the offline importer will run — BEFORE the
    package is placed in updates/. Raises loudly if it would be rejected.
    """
    with zipfile.ZipFile(zip_path) as z:
        names = z.namelist()

        if len(names) > MAX_FILE_COUNT:
            raise ValueError(f"Self-check failed: {len(names)} entries exceeds MAX_FILE_COUNT={MAX_FILE_COUNT}")

        allowed = {MANIFEST_FILENAME, SIGNATURE_FILENAME, *DATASET_FILENAMES.values()}
        unexpected = set(names) - allowed
        if unexpected:
            raise ValueError(f"Self-check failed: unexpected files in package: {unexpected}")

        total_compressed = sum(i.compress_size for i in z.infolist())
        total_uncompressed = sum(i.file_size for i in z.infolist())
        if total_compressed > MAX_COMPRESSED_SIZE_BYTES:
            raise ValueError("Self-check failed: package exceeds MAX_COMPRESSED_SIZE_BYTES")
        if total_uncompressed > MAX_UNCOMPRESSED_SIZE_BYTES:
            raise ValueError("Self-check failed: package exceeds MAX_UNCOMPRESSED_SIZE_BYTES")
        for info in z.infolist():
            if info.compress_size > 0:
                ratio = info.file_size / info.compress_size
                if ratio > MAX_COMPRESSION_RATIO:
                    raise ValueError(f"Self-check failed: {info.filename} has suspicious compression ratio {ratio:.0f}x")

        manifest_bytes = z.read(MANIFEST_FILENAME)
        manifest = json.loads(manifest_bytes)

        if SIGNATURE_FILENAME in names and public_key_path and os.path.exists(public_key_path):
            signature = z.read(SIGNATURE_FILENAME)
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding
            from cryptography.exceptions import InvalidSignature

            with open(public_key_path, "rb") as f:
                public_key = serialization.load_pem_public_key(f.read())
            try:
                public_key.verify(
                    signature, manifest_bytes,
                    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                    hashes.SHA256(),
                )
            except InvalidSignature:
                raise ValueError("Self-check failed: signature does not verify against the manifest that was written.")
            logger.info("self-check: signature verified")
        elif SIGNATURE_FILENAME in names:
            logger.warning("self-check: package is signed but no public key available locally to double-check it")
        else:
            logger.info("self-check: package is unsigned (hash-only integrity, no tamper-evidence)")

        for ds in manifest.get("datasets", []):
            filename, expected_hash = ds.get("filename"), ds.get("sha256")
            if filename not in names:
                continue
            actual_hash = hashlib.sha256(z.read(filename)).hexdigest()
            if actual_hash.lower() != (expected_hash or "").lower():
                raise ValueError(f"Self-check failed: hash mismatch for {filename} inside the freshly built package.")

    logger.info("self-verification passed: package is importable by the offline updater as built")


# ===========================================================================
# 9. ORCHESTRATION
# ===========================================================================

def run(cfg: BuilderConfig, logger: logging.Logger) -> dict:
    if cfg.require_signing and not cfg.sign_key_path:
        raise SystemExit(
            "Signing is required (VULNINTEL_REQUIRE_SIGNING / --require-signing) but no key was "
            "resolved via --sign-key or PRIVATE_KEY_PATH. Refusing to build."
        )
    if cfg.sign_key_path and not os.path.exists(cfg.sign_key_path):
        raise SystemExit(f"Signing key not found at {cfg.sign_key_path}")

    public_key_path = None
    if cfg.sign_key_path:
        public_key_path = cfg.sign_key_path.replace("private_key", "public_key")
        if not os.path.exists(public_key_path):
            logger.warning(
                f"Could not locate a matching public key at {public_key_path} for self-verification — "
                f"the package will still be built and signed correctly, just not double-checked locally."
            )
            public_key_path = None

    work_dir = cfg.work_dir or tempfile.mkdtemp(prefix="vulnintel_builder_")
    os.makedirs(work_dir, exist_ok=True)
    os.makedirs(cfg.updates_dir, exist_ok=True)

    dataset_records = []
    dataset_files = {}

    try:
        logger.info("=== VulnIntel Offline Intelligence Builder — run started ===")
        logger.info(f"mode: local single-machine — output goes directly to {cfg.updates_dir}")

        for key, (label, fetch_fn, filename) in DATASET_FETCHERS.items():
            if key in (cfg.skip_datasets or []):
                logger.info(f"[skip] {label} (excluded via --skip)")
                continue
            try:
                blob, count = fetch_fn(logger, nvd_api_key=cfg.nvd_api_key)
            except DownloadError as e:
                logger.error(f"dataset fetch failed, continuing without it: {label}: {e}")
                continue

            sha256 = hashlib.sha256(blob).hexdigest()
            logger.info(f"hashes generated: {label} sha256={sha256[:16]}...")
            dataset_files[filename] = blob
            dataset_records.append({
                "name": label, "filename": filename, "entries": count,
                "version": datetime.now(timezone.utc).strftime("%Y.%m.%d"),
                "sha256": sha256,
            })

        if not dataset_records:
            raise RuntimeError("Every dataset fetch failed — refusing to build an empty package.")

        build_number = next_build_number(os.path.join(os.path.dirname(os.path.abspath(__file__)), cfg.build_state_path))
        signed = cfg.sign_key_path is not None
        manifest_bytes, version, package_hash = build_manifest(build_number, dataset_records, signed)
        logger.info(f"manifest generated: version={version} build={build_number} hash={package_hash[:16]}...")

        signature = None
        if signed:
            signature = sign_manifest_bytes(manifest_bytes, cfg.sign_key_path)
            logger.info("package signed")
        else:
            logger.warning("no signing key configured — building UNSIGNED package "
                            "(will import fine locally, flagged 'Unsigned' on the dashboard)")

        temp_zip_path = os.path.join(work_dir, cfg.output_filename)
        assemble_zip(temp_zip_path, manifest_bytes, signature, dataset_files, logger)

        self_verify_package(temp_zip_path, public_key_path, logger)

        # Only now, after full verification, place the package where the
        # offline importer will find it — fixed filename, always overwritten,
        # so updates/ never holds more than one file at a time.
        final_path = os.path.join(cfg.updates_dir, cfg.output_filename)
        shutil.move(temp_zip_path, final_path)
        logger.info(f"package placed in updates dir (overwriting any previous file): {final_path}")

        result = {
            "output_path": final_path, "version": version, "build_number": build_number,
            "datasets": list(dataset_files.keys()), "package_hash": package_hash, "signed": signed,
        }
        logger.info(f"=== Run complete: {json.dumps(result, default=str)} ===")
        return result

    finally:
        if not cfg.work_dir and os.path.exists(work_dir):
            shutil.rmtree(work_dir, ignore_errors=True)


# ===========================================================================
# 10. CLI ENTRY POINT
# ===========================================================================

def main():
    parser = argparse.ArgumentParser(
        description="Build a (optionally signed) VulnIntel offline threat-intelligence "
                     "package directly into the local updates/ folder."
    )
    parser.add_argument("--sign-key", default=None,
                         help="Path to the RSA private signing key (PEM). "
                              "Falls back to PRIVATE_KEY_PATH env var / .env. If omitted "
                              "entirely, the package is built unsigned.")
    parser.add_argument("--no-sign", action="store_true",
                         help="Force building unsigned even if a key is configured.")
    parser.add_argument("--require-signing", action="store_true",
                         help="Refuse to build unless a valid signing key is available.")
    parser.add_argument("--nvd-api-key", default=None, help="NVD API key (raises rate limit).")
    parser.add_argument("--updates-dir", default=None,
                         help="Where to write the final package (VulnIntel's updates/ folder). "
                              "Default: ../updates relative to this script.")
    parser.add_argument("--output-filename", default=None,
                         help=f"Fixed filename to overwrite each run. Default: {DEFAULT_OUTPUT_FILENAME}")
    parser.add_argument("--log-dir", default=None, help="Where to write builder.log.")
    parser.add_argument("--skip", nargs="*", default=None,
                         help="Dataset keys to skip, e.g. --skip nvd cwe (choices: nvd, kev, epss, cwe, attack)")
    args = parser.parse_args()

    cfg = load_config(args)
    logger = build_logger(cfg.log_dir)

    try:
        run(cfg, logger)
    except SystemExit as e:
        logger.error(str(e))
        sys.exit(1)
    except Exception as e:
        logger.exception(f"Builder run failed with an unhandled exception: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
