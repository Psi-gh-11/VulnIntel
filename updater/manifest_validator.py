"""
manifest_validator.py
Pure, offline validation of a Threat Intel Package manifest.
No filesystem writes, no network calls — just schema + type + sanity checks.

Called ONLY on a manifest whose signature has already been verified
(see verify_package.verify_signature_in_archive) — this module still
validates defensively regardless, since "signed" and "well-formed" are
different properties and both must hold.
"""
import re
from datetime import datetime, timezone

REQUIRED_FIELDS = ["packageVersion", "created", "generatedBy", "datasets"]
REQUIRED_DATASET_FIELDS = ["name", "filename", "sha256"]

# filenames this VulnIntel build actually knows how to import
# (kept in sync with services/threat_intel_service.py DATASET_IMPORTERS)
KNOWN_DATASET_FILES = {"nvd.json", "epss.csv", "kev.json", "cwe.json", "attack_mapping.json"}

# Manifest schema versions this build understands. Bump when the manifest
# shape changes; old packages built for an unsupported schema are rejected
# rather than silently misparsed.
SUPPORTED_SCHEMA_VERSIONS = {"1.0", "1.1"}

VERSION_PATTERN = re.compile(r"^\d{4}\.\d{2}\.\d{2}$")  # e.g. 2026.07.11
SHA256_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")


class ManifestError(ValueError):
    pass


def _is_iso8601(value: str) -> bool:
    if not isinstance(value, str):
        return False
    try:
        # datetime.fromisoformat handles 'Z' only from 3.11+; normalise manually for portability
        v = value.replace("Z", "+00:00")
        datetime.fromisoformat(v)
        return True
    except ValueError:
        return False


def _parse_iso8601(value: str):
    v = value.replace("Z", "+00:00")
    dt = datetime.fromisoformat(v)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def validate_manifest_schema(manifest: dict) -> list:
    """Returns a list of human-readable errors. Empty list = valid."""
    errors = []

    if not isinstance(manifest, dict):
        return ["manifest.json is not a JSON object."]

    # --- required fields present ---
    for field in REQUIRED_FIELDS:
        if field not in manifest:
            errors.append(f"manifest.json missing required field: '{field}'")

    # --- schema version (optional field, but if present must be supported) ---
    schema_version = manifest.get("schemaVersion")
    if schema_version is not None and str(schema_version) not in SUPPORTED_SCHEMA_VERSIONS:
        errors.append(
            f"Unsupported manifest schemaVersion '{schema_version}' — this build supports "
            f"{sorted(SUPPORTED_SCHEMA_VERSIONS)}. Refusing to import a package built for an "
            f"unrecognised schema rather than guessing its structure."
        )

    # --- packageVersion format + type ---
    pkg_version = manifest.get("packageVersion")
    if pkg_version is not None:
        if not isinstance(pkg_version, str) or not VERSION_PATTERN.match(pkg_version):
            errors.append(
                f"packageVersion '{pkg_version}' is not in the expected YYYY.MM.DD format."
            )

    # --- buildNumber type, if present ---
    if "buildNumber" in manifest and not isinstance(manifest["buildNumber"], (int, str)):
        errors.append("buildNumber must be an integer or string.")

    # --- timestamp fields: type, ISO-8601 format, not in the future ---
    now = datetime.now(timezone.utc)
    for ts_field in ("created", "generatedAt"):
        if ts_field in manifest:
            ts_value = manifest[ts_field]
            if not _is_iso8601(ts_value):
                errors.append(f"'{ts_field}' is not a valid ISO-8601 timestamp: {ts_value!r}")
            else:
                parsed = _parse_iso8601(ts_value)
                if parsed > now:
                    errors.append(
                        f"'{ts_field}' value {ts_value} is in the future — rejecting as suspicious "
                        f"(possible clock manipulation or forged package)."
                    )

    # --- generatedBy type ---
    if "generatedBy" in manifest and not isinstance(manifest["generatedBy"], str):
        errors.append("generatedBy must be a string.")

    # --- packageHash format, if present ---
    if "packageHash" in manifest:
        ph = manifest["packageHash"]
        if not isinstance(ph, str) or not SHA256_PATTERN.match(ph):
            errors.append("packageHash is present but is not a valid 64-character hex SHA-256 string.")

    # --- datasets: type, per-entry fields, duplicate names, hash format ---
    if "datasets" in manifest:
        if not isinstance(manifest["datasets"], list) or not manifest["datasets"]:
            errors.append("manifest.json 'datasets' must be a non-empty list.")
        else:
            seen_names = set()
            seen_filenames = set()
            for i, ds in enumerate(manifest["datasets"]):
                if not isinstance(ds, dict):
                    errors.append(f"datasets[{i}] is not an object.")
                    continue

                for f in REQUIRED_DATASET_FIELDS:
                    if f not in ds:
                        errors.append(f"datasets[{i}] missing required field: '{f}'")

                name = ds.get("name")
                if name is not None:
                    if name in seen_names:
                        errors.append(f"Duplicate dataset name in manifest: '{name}'")
                    seen_names.add(name)

                filename = ds.get("filename")
                if filename is not None:
                    if filename in seen_filenames:
                        errors.append(f"Duplicate dataset filename in manifest: '{filename}'")
                    seen_filenames.add(filename)
                    if filename not in KNOWN_DATASET_FILES:
                        errors.append(
                            f"datasets[{i}] filename '{filename}' is not a recognised dataset "
                            f"type for this VulnIntel build — skipping it is safe, but flag if unexpected."
                        )

                sha = ds.get("sha256")
                if sha is not None and (not isinstance(sha, str) or not SHA256_PATTERN.match(sha)):
                    errors.append(f"datasets[{i}] sha256 is not a valid 64-character hex string.")

                entries = ds.get("entries")
                if entries is not None and (not isinstance(entries, int) or entries < 0):
                    errors.append(f"datasets[{i}] entries must be a non-negative integer.")

    return errors


def is_newer_version(candidate_version: str, current_version: str) -> bool:
    """
    Rollback protection. Versions are date-based strings like '2026.07.11'.
    Falls back to plain string comparison if not date-shaped.
    """
    if not current_version:
        return True

    def _key(v):
        parts = v.replace("-", ".").split(".")
        try:
            return tuple(int(p) for p in parts)
        except ValueError:
            return None

    ck, curk = _key(candidate_version), _key(current_version)
    if ck is not None and curk is not None:
        return ck > curk
    return candidate_version > current_version


def is_newer_package(candidate_version: str, candidate_build, current_version: str, current_build) -> bool:
    """
    Same as is_newer_version(), but with a build-number tiebreaker for
    same-day rebuilds. Version is date-based (YYYY.MM.DD), so two packages
    built hours apart on the same day have an EQUAL version — without this,
    the second one is wrongly rejected as a rollback. buildNumber is a
    monotonic counter, so when versions tie, the higher build number wins.
    """
    if not current_version:
        return True
    if is_newer_version(candidate_version, current_version):
        return True
    if candidate_version != current_version:
        return False  # strictly older date — always reject regardless of build number

    # Same date: compare build numbers. Missing/non-numeric build numbers
    # are treated as 0 so a package without one never beats a numbered one.
    def _build_key(b):
        try:
            return int(b)
        except (TypeError, ValueError):
            return 0

    return _build_key(candidate_build) > _build_key(current_build)
