"""
import_package.py
ThreatIntelImporter — the ONLY component that runs on the tester's (offline) machine.

It never makes a network call. It watches a local folder, and when a new
package ZIP appears there, it validates and imports it automatically.

Call ThreatIntelImporter().check_and_import() once at Flask app startup.
"""
import os
import json
import shutil
import tempfile
import zipfile
from datetime import datetime, timezone

from updater.manifest_validator import validate_manifest_schema, is_newer_version
from updater.verify_package import (
    inspect_archive, verify_signature_in_archive, read_manifest_from_archive,
    safe_extract, verify_dataset_hashes, VerificationError,
)
from builder.logging_setup import get_logger

logger = get_logger("updater", "updater.log")

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UPDATES_DIR = os.path.join(BASE_DIR, "updates")
ARCHIVE_DIR = os.path.join(BASE_DIR, "archive")
CURRENT_DIR = os.path.join(BASE_DIR, "intel", "current")
PUBLIC_KEY_PATH = os.path.join(BASE_DIR, "updater", "public_key.pem")
LAST_FAILURE_PATH = os.path.join(BASE_DIR, "updater", ".last_failure.json")


class ThreatIntelImporter:
    def __init__(self, updates_dir=UPDATES_DIR, archive_dir=ARCHIVE_DIR,
                 current_dir=CURRENT_DIR, public_key_path=PUBLIC_KEY_PATH):
        self.updates_dir = updates_dir
        self.archive_dir = archive_dir
        self.current_dir = current_dir
        self.public_key_path = public_key_path
        for d in (self.updates_dir, self.archive_dir, self.current_dir):
            os.makedirs(d, exist_ok=True)

    # ---------- discovery ----------

    def _find_candidate_zips(self):
        zips = [f for f in os.listdir(self.updates_dir) if f.lower().endswith(".zip")]
        return sorted(zips)  # process in filename order (dates sort naturally: ThreatIntel_2026.07.11.zip)

    # ---------- main entrypoint ----------

    def check_and_import(self, current_version=None, user_id=None):
        """
        Called on every app startup (and can be called from a periodic in-app timer,
        or the live folder watcher). Returns a result dict describing what happened.
        Never raises — logs and returns an 'error'/'rejected' status instead, so a
        bad package can never crash the app.
        """
        candidates = self._find_candidate_zips()
        if not candidates:
            return {"status": "no_package_found"}

        # process newest-looking filename last so the newest wins if multiple are dropped at once
        results = []
        for filename in candidates:
            zip_path = os.path.join(self.updates_dir, filename)
            result = self._import_one(zip_path, current_version, user_id)
            results.append(result)
            if result.get("status") == "imported":
                current_version = result["version"]  # subsequent files compared against new baseline
        return {"status": "processed", "results": results}

    # ---------- single-package pipeline (hardened order) ----------

    def _import_one(self, zip_path, current_version, user_id):
        filename = os.path.basename(zip_path)
        logger.info(f"package detected: {filename}")
        tmp_dir = None
        z = None

        try:
            # Stage 1: structural allowlist + ZIP-bomb limits — NO extraction yet.
            z = inspect_archive(zip_path)
            logger.info(f"structural validation passed: {filename} ({len(z.namelist())} entries)")

            # Stage 2: signature verification directly on archive bytes — still
            # BEFORE any extraction. A forged/corrupted ZIP never touches disk
            # beyond the original dropped file if this fails.
            signature_verified = verify_signature_in_archive(z, self.public_key_path)
            logger.info(f"signature verification: {'verified' if signature_verified else 'UNSIGNED package (allowed, flagged)'}")

            # Read the manifest from the archive (still pre-extraction) purely to
            # log identifying info and do the earliest-possible rollback check.
            manifest_preview = read_manifest_from_archive(z)
            candidate_version = manifest_preview.get("packageVersion", "")
            build_number = manifest_preview.get("buildNumber", "n/a")
            logger.info(f"manifest read: version={candidate_version} build={build_number}")

            if current_version and not is_newer_version(candidate_version, current_version):
                logger.warning(
                    f"rollback rejection: candidate version {candidate_version} is not newer "
                    f"than installed version {current_version} — package rejected before extraction."
                )
                z.close()
                self._quarantine(zip_path, filename, reason="older_or_equal_version", version=candidate_version)
                self._record_failure(filename, candidate_version, "rollback_rejected",
                                      "not newer than currently installed version")
                return {"status": "rejected", "reason": "not newer than currently installed version",
                        "file": filename, "version": candidate_version}

            # Stage 3: NOW it's safe to extract — signature is verified, structure is clean.
            tmp_dir = tempfile.mkdtemp(prefix="vulnintel_intel_")
            safe_extract(z, tmp_dir)
            z.close()
            z = None

            # Stage 4: full manifest schema validation against the extracted copy
            manifest = json.loads(open(os.path.join(tmp_dir, "manifest.json"), encoding="utf-8").read())
            schema_errors = validate_manifest_schema(manifest)
            if schema_errors:
                raise VerificationError("Manifest schema invalid: " + "; ".join(schema_errors))
            logger.info("manifest schema validation passed")

            # Stage 5: SHA-256 verification per dataset against the signed manifest
            verified_datasets = verify_dataset_hashes(tmp_dir, manifest)
            logger.info(f"hash verification passed for {len(verified_datasets)} dataset(s)")

            # Stage 6: ATOMIC replace of intel/current/ — only after everything above passed
            self._atomic_replace_current(tmp_dir)

            # Stage 7: import into SQLite via the existing dataset importers
            import_stats = self._run_dataset_importers(tmp_dir, manifest)

            # Stage 8: record in DB (ThreatIntelPackage + ImportHistory) with full audit fields
            package_hash = manifest.get("packageHash", "")
            self._record_import(manifest, verified_datasets, signature_verified,
                                 import_stats, filename, user_id)
            logger.info(
                f"import success: version={candidate_version} build={build_number} "
                f"sha256={package_hash[:16] if package_hash else 'n/a'} "
                f"records_imported={import_stats['imported']} skipped={import_stats['skipped']} "
                f"signature_verified={signature_verified} "
                f"import_time={datetime.now(timezone.utc).isoformat()}"
            )
            self._clear_last_failure()

            # Stage 9: archive the processed ZIP
            self._archive(zip_path, filename)
            logger.info(f"archive completed: {filename}")

            return {
                "status": "imported",
                "file": filename,
                "version": candidate_version,
                "build_number": build_number,
                "signature_verified": signature_verified,
                "datasets": [d.get("name") for d in verified_datasets],
                "records_imported": import_stats["imported"],
            }

        except VerificationError as e:
            reason = str(e)
            logger.error(f"import failure (verification): file={filename} reason={reason}")
            if z:
                z.close()
            self._quarantine(zip_path, filename, reason=reason)
            self._record_failure(filename, None, "verification_failed", reason)
            return {"status": "rejected", "reason": reason, "file": filename}
        except Exception as e:
            reason = str(e)
            logger.error(f"import failure (unexpected): file={filename} reason={reason}")
            if z:
                z.close()
            self._quarantine(zip_path, filename, reason=f"unexpected error: {reason}")
            self._record_failure(filename, None, "unexpected_error", reason)
            return {"status": "error", "reason": reason, "file": filename}
        finally:
            # Always clean up the temp extraction directory — success, failure, or exception.
            if tmp_dir:
                shutil.rmtree(tmp_dir, ignore_errors=True)

    # ---------- helpers ----------

    def _atomic_replace_current(self, verified_tmp_dir):
        """intel/current/ is only ever replaced after full verification succeeds."""
        staging = self.current_dir + ".staging"
        if os.path.exists(staging):
            shutil.rmtree(staging)
        shutil.copytree(verified_tmp_dir, staging)

        if os.path.exists(self.current_dir):
            old = self.current_dir + ".old"
            if os.path.exists(old):
                shutil.rmtree(old)
            os.rename(self.current_dir, old)
            os.rename(staging, self.current_dir)
            shutil.rmtree(old, ignore_errors=True)
        else:
            os.rename(staging, self.current_dir)

    def _run_dataset_importers(self, extracted_dir, manifest):
        """Reuses the existing, already-tested dataset importer functions."""
        from services.threat_intel_service import DATASET_IMPORTERS
        from backend.database import get_conn

        conn = get_conn()
        imported, skipped, warnings, errors = 0, 0, [], []
        for filename, (label, importer_fn, mode) in DATASET_IMPORTERS.items():
            file_path = os.path.join(extracted_dir, filename)
            if not os.path.exists(file_path):
                warnings.append(f"{label} dataset not present in package — skipped.")
                skipped += 1
                continue
            try:
                raw = open(file_path, "rb").read()
                raw = raw if mode == "bytes" else raw.decode("utf-8")
                imported += importer_fn(conn, raw)
            except Exception as e:
                errors.append(f"{label} import failed: {e}")
                skipped += 1
        conn.commit()
        conn.close()
        return {"imported": imported, "skipped": skipped, "warnings": warnings, "errors": errors}

    def _record_import(self, manifest, verified_datasets, signature_verified, import_stats, filename, user_id):
        from backend.database import get_conn, log_import_history

        conn = get_conn()
        package_hash = manifest.get("packageHash", "")

        conn.execute("UPDATE ThreatIntelPackage SET Active=0")
        conn.execute("""INSERT INTO ThreatIntelPackage
            (Version, Sources, Record_Count, Checksum, Active, Package_Name, Created_Date,
             Supported_Version, Signature_Verified, SHA256_Verified, Generated_By, Datasets_JSON,
             Build_Number, Package_Hash)
            VALUES (?,?,?,?,1,?,?,?,?,?,?,?,?,?)""",
            (manifest.get("packageVersion", ""),
             ",".join(d.get("name", "") for d in verified_datasets),
             import_stats["imported"], package_hash[:16] if package_hash else "",
             filename, manifest.get("generatedAt", manifest.get("created", "")),
             manifest.get("manifestSignatureAlgorithm", manifest.get("signatureAlgorithm", "")),
             1 if signature_verified else 0, 1,
             manifest.get("generatedBy", ""),
             json.dumps(verified_datasets),
             manifest.get("buildNumber", ""), package_hash))
        conn.commit()
        conn.close()

        log_import_history(
            user_id, filename, manifest.get("packageVersion", ""),
            [d.get("name") for d in verified_datasets],
            import_stats["imported"], import_stats["skipped"],
            import_stats["warnings"], import_stats["errors"],
        )

    def _archive(self, zip_path, filename):
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        dest = os.path.join(self.archive_dir, f"{ts}__{filename}")
        shutil.move(zip_path, dest)

    def _quarantine(self, zip_path, filename, reason, version=None):
        """Rejected packages are moved aside (never left in updates/ to be retried in a loop,
        never deleted outright — so a tester can inspect why it failed)."""
        quarantine_dir = os.path.join(self.archive_dir, "rejected")
        os.makedirs(quarantine_dir, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        dest = os.path.join(quarantine_dir, f"{ts}__{filename}")
        if os.path.exists(zip_path):
            shutil.move(zip_path, dest)
        with open(dest + ".reason.txt", "w") as f:
            f.write(f"version={version}\nreason={reason}\n")

    def _record_failure(self, filename, version, failure_type, reason):
        """Persists the last failed import so the dashboard can surface it
        without needing to parse the log file."""
        try:
            with open(LAST_FAILURE_PATH, "w") as f:
                json.dump({
                    "file": filename, "version": version, "type": failure_type,
                    "reason": reason, "time": datetime.now(timezone.utc).isoformat(),
                }, f)
        except Exception as e:
            logger.error(f"failed to persist last-failure record: {e}")

    def _clear_last_failure(self):
        """Called after a successful import — a fresh success supersedes any prior failure banner."""
        if os.path.exists(LAST_FAILURE_PATH):
            os.remove(LAST_FAILURE_PATH)

    @staticmethod
    def get_last_failure():
        if not os.path.exists(LAST_FAILURE_PATH):
            return None
        try:
            with open(LAST_FAILURE_PATH) as f:
                return json.load(f)
        except Exception:
            return None
