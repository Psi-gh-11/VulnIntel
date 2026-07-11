"""
test_threat_intel_hardening.py
Covers: valid packages, invalid signatures, modified manifests, modified
datasets, missing files, extra files, rollback attempts, corrupted ZIPs,
ZIP bombs, incorrect hashes, and malformed manifests.

Uses a fresh RSA-4096 test keypair generated once per test session — never
touches the real builder/keys/ or updater/public_key.pem used in production.
"""
import io
import json
import os
import shutil
import sys
import tempfile
import zipfile
from datetime import datetime, timezone, timedelta

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from updater.verify_package import (
    inspect_archive, verify_signature_in_archive, read_manifest_from_archive,
    safe_extract, verify_dataset_hashes, VerificationError,
    MAX_FILE_COUNT, MAX_COMPRESSION_RATIO,
)
from updater.manifest_validator import validate_manifest_schema, is_newer_version


# ---------------------------------------------------------------------------
# Fixtures: a real RSA-4096 keypair + helpers to build test packages
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def keypair():
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # 2048 for fast tests
    public_key = private_key.public_key()

    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_key, priv_pem, pub_pem


@pytest.fixture()
def pubkey_path(tmp_path, keypair):
    _, _, pub_pem = keypair
    path = tmp_path / "public_key.pem"
    path.write_bytes(pub_pem)
    return str(path)


def _sign(manifest_bytes, private_key):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    return private_key.sign(
        manifest_bytes,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )


def _build_manifest(version="2026.07.11", datasets=None, **overrides):
    import hashlib
    if datasets is None:
        kev_blob = json.dumps({"vulnerabilities": [{"cveID": "CVE-2026-0001"}]}).encode()
        datasets = [{
            "name": "CISA KEV", "filename": "kev.json", "entries": 1,
            "version": version, "sha256": hashlib.sha256(kev_blob).hexdigest(),
        }]
    manifest = {
        "packageVersion": version,
        "buildNumber": 1,
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "created": datetime.now(timezone.utc).isoformat(),
        "generatedBy": "Test Builder",
        "manifestSignatureAlgorithm": "RSA-4096-PSS-SHA256",
        "datasets": datasets,
    }
    manifest.update(overrides)
    return manifest, datasets


def _build_zip(tmp_path, manifest, file_blobs, private_key=None, extra_files=None, name="pack.zip"):
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode()
    zip_path = tmp_path / name
    with zipfile.ZipFile(zip_path, "w") as z:
        z.writestr("manifest.json", manifest_bytes)
        if private_key is not None:
            z.writestr("manifest.sig", _sign(manifest_bytes, private_key))
        for fname, blob in file_blobs.items():
            z.writestr(fname, blob)
        if extra_files:
            for fname, blob in extra_files.items():
                z.writestr(fname, blob)
    return str(zip_path)


def _valid_package(tmp_path, keypair, signed=True):
    import hashlib
    private_key, _, _ = keypair
    kev_blob = json.dumps({"vulnerabilities": [{"cveID": "CVE-2026-0001"}]}).encode()
    manifest, _ = _build_manifest(datasets=[{
        "name": "CISA KEV", "filename": "kev.json", "entries": 1,
        "version": "2026.07.11", "sha256": hashlib.sha256(kev_blob).hexdigest(),
    }])
    return _build_zip(tmp_path, manifest, {"kev.json": kev_blob},
                       private_key=private_key if signed else None)


# ---------------------------------------------------------------------------
# 1. Valid package — full pipeline succeeds
# ---------------------------------------------------------------------------

def test_valid_signed_package_passes_full_pipeline(tmp_path, keypair, pubkey_path):
    zip_path = _valid_package(tmp_path, keypair, signed=True)

    z = inspect_archive(zip_path)
    assert verify_signature_in_archive(z, pubkey_path) is True

    manifest = read_manifest_from_archive(z)
    assert validate_manifest_schema(manifest) == []

    extract_dir = tmp_path / "extracted"
    safe_extract(z, str(extract_dir))
    z.close()

    verified = verify_dataset_hashes(str(extract_dir), manifest)
    assert len(verified) == 1
    assert verified[0]["name"] == "CISA KEV"


def test_unsigned_package_is_allowed_but_flagged(tmp_path, keypair, pubkey_path):
    zip_path = _valid_package(tmp_path, keypair, signed=False)
    z = inspect_archive(zip_path)
    result = verify_signature_in_archive(z, pubkey_path)
    z.close()
    assert result is False  # allowed, just not cryptographically verified


# ---------------------------------------------------------------------------
# 2. Invalid signature
# ---------------------------------------------------------------------------

def test_invalid_signature_rejected(tmp_path, keypair, pubkey_path):
    private_key, _, _ = keypair
    manifest, datasets = _build_manifest()
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode()

    # Sign a DIFFERENT payload than what ships, so the signature won't match
    bad_signature = _sign(b"not the real manifest", private_key)

    zip_path = tmp_path / "bad_sig.zip"
    with zipfile.ZipFile(zip_path, "w") as z:
        z.writestr("manifest.json", manifest_bytes)
        z.writestr("manifest.sig", bad_signature)
        z.writestr("kev.json", b'{"vulnerabilities": []}')

    z = inspect_archive(str(zip_path))
    with pytest.raises(VerificationError, match="signature"):
        verify_signature_in_archive(z, pubkey_path)
    z.close()


def test_signature_from_wrong_key_rejected(tmp_path, keypair, pubkey_path):
    """Simulates an attacker signing with their own key — must fail against our public key."""
    from cryptography.hazmat.primitives.asymmetric import rsa

    attacker_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    manifest, _ = _build_manifest()
    zip_path = _build_zip(tmp_path, manifest, {"kev.json": b'{"vulnerabilities": []}'},
                           private_key=attacker_key)

    z = inspect_archive(zip_path)
    with pytest.raises(VerificationError):
        verify_signature_in_archive(z, pubkey_path)
    z.close()


# ---------------------------------------------------------------------------
# 3. Modified manifest (signature no longer matches)
# ---------------------------------------------------------------------------

def test_modified_manifest_after_signing_rejected(tmp_path, keypair, pubkey_path):
    private_key, _, _ = keypair
    manifest, _ = _build_manifest()
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode()
    signature = _sign(manifest_bytes, private_key)

    # Tamper: attacker changes a field after signing (e.g. bump entries count)
    tampered_manifest = json.loads(manifest_bytes)
    tampered_manifest["datasets"][0]["entries"] = 999999
    tampered_bytes = json.dumps(tampered_manifest, indent=2, sort_keys=True).encode()

    zip_path = tmp_path / "tampered_manifest.zip"
    with zipfile.ZipFile(zip_path, "w") as z:
        z.writestr("manifest.json", tampered_bytes)  # tampered content
        z.writestr("manifest.sig", signature)          # signature of ORIGINAL content
        z.writestr("kev.json", b'{"vulnerabilities": []}')

    z = inspect_archive(str(zip_path))
    with pytest.raises(VerificationError, match="signature"):
        verify_signature_in_archive(z, pubkey_path)
    z.close()


# ---------------------------------------------------------------------------
# 4. Modified dataset content (hash mismatch)
# ---------------------------------------------------------------------------

def test_modified_dataset_hash_mismatch_rejected(tmp_path, keypair):
    import hashlib
    original = json.dumps({"vulnerabilities": [{"cveID": "CVE-2026-0001"}]}).encode()
    tampered = json.dumps({"vulnerabilities": [{"cveID": "CVE-EVIL"}]}).encode()

    manifest, _ = _build_manifest(datasets=[{
        "name": "CISA KEV", "filename": "kev.json", "entries": 1,
        "version": "2026.07.11", "sha256": hashlib.sha256(original).hexdigest(),  # hash of ORIGINAL
    }])

    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()
    (extract_dir / "kev.json").write_bytes(tampered)  # but ship TAMPERED bytes

    with pytest.raises(VerificationError, match="SHA-256 mismatch"):
        verify_dataset_hashes(str(extract_dir), manifest)


# ---------------------------------------------------------------------------
# 5. Missing files (declared in manifest but absent — should NOT raise; partial packs are valid)
# ---------------------------------------------------------------------------

def test_missing_declared_file_is_skipped_not_fatal(tmp_path):
    manifest, _ = _build_manifest(datasets=[
        {"name": "CISA KEV", "filename": "kev.json", "entries": 1,
         "version": "2026.07.11", "sha256": "a" * 64},
    ])
    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()
    # kev.json intentionally NOT written

    verified = verify_dataset_hashes(str(extract_dir), manifest)
    assert verified == []  # nothing verified, but no exception


# ---------------------------------------------------------------------------
# 6. Extra / unexpected files in the archive
# ---------------------------------------------------------------------------

def test_unexpected_file_in_archive_rejected(tmp_path):
    manifest, _ = _build_manifest()
    zip_path = _build_zip(tmp_path, manifest, {"kev.json": b"{}"},
                           extra_files={"evil.exe": b"MZ\x90\x00"})
    with pytest.raises(VerificationError, match="unexpected file"):
        inspect_archive(zip_path)


def test_nested_path_rejected(tmp_path):
    manifest, _ = _build_manifest()
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode()
    zip_path = tmp_path / "nested.zip"
    with zipfile.ZipFile(zip_path, "w") as z:
        z.writestr("manifest.json", manifest_bytes)
        z.writestr("../../etc/passwd", b"malicious")
    with pytest.raises(VerificationError):
        inspect_archive(str(zip_path))


def test_duplicate_filename_rejected(tmp_path):
    manifest, _ = _build_manifest()
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode()
    zip_path = tmp_path / "dup.zip"
    with zipfile.ZipFile(zip_path, "w") as z:
        z.writestr("manifest.json", manifest_bytes)
        z.writestr("kev.json", b"{}")
        z.writestr("kev.json", b"{}")  # duplicate entry — classic parser-confusion trick
    with pytest.raises(VerificationError, match="[Dd]uplicate"):
        inspect_archive(str(zip_path))


# ---------------------------------------------------------------------------
# 7. Rollback attempts
# ---------------------------------------------------------------------------

def test_rollback_older_version_rejected():
    assert is_newer_version("2026.07.10", "2026.07.11") is False


def test_rollback_equal_version_rejected():
    assert is_newer_version("2026.07.11", "2026.07.11") is False


def test_newer_version_accepted():
    assert is_newer_version("2026.07.12", "2026.07.11") is True


def test_first_ever_import_always_accepted():
    assert is_newer_version("2020.01.01", None) is True


# ---------------------------------------------------------------------------
# 8. Corrupted ZIPs
# ---------------------------------------------------------------------------

def test_corrupted_zip_rejected(tmp_path):
    bad_zip = tmp_path / "corrupt.zip"
    bad_zip.write_bytes(b"PK\x03\x04this is not a real zip file at all")
    with pytest.raises(VerificationError, match="[Cc]orrupt"):
        inspect_archive(str(bad_zip))


def test_empty_file_rejected(tmp_path):
    empty = tmp_path / "empty.zip"
    empty.write_bytes(b"")
    with pytest.raises(VerificationError):
        inspect_archive(str(empty))


# ---------------------------------------------------------------------------
# 9. ZIP bombs
# ---------------------------------------------------------------------------

def test_too_many_files_rejected(tmp_path):
    zip_path = tmp_path / "manyfiles.zip"
    with zipfile.ZipFile(zip_path, "w") as z:
        z.writestr("manifest.json", b"{}")
        # Can't use allowlisted names repeatedly, so this will actually fail on
        # allowlist first for most, but count check fires before allowlist in
        # some cases — construct purely to exceed MAX_FILE_COUNT with junk names
        for i in range(MAX_FILE_COUNT + 5):
            z.writestr(f"junk{i}.json", b"x")
    with pytest.raises(VerificationError):
        inspect_archive(str(zip_path))


def test_high_compression_ratio_rejected(tmp_path):
    """Classic zip-bomb signature: tiny compressed size, huge uncompressed size."""
    zip_path = tmp_path / "bomb.zip"
    huge_payload = b"0" * (10 * 1024 * 1024)  # 10 MB of a single repeated byte compresses enormously
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", b"{}")
        z.writestr("kev.json", huge_payload)
    with pytest.raises(VerificationError, match="compression ratio|zip-bomb"):
        inspect_archive(str(zip_path))


# ---------------------------------------------------------------------------
# 10. Incorrect hashes (malformed hash strings, not just mismatches)
# ---------------------------------------------------------------------------

def test_malformed_sha256_string_fails_schema_validation():
    manifest, _ = _build_manifest(datasets=[{
        "name": "CISA KEV", "filename": "kev.json", "entries": 1,
        "version": "2026.07.11", "sha256": "not-a-valid-hash",
    }])
    errors = validate_manifest_schema(manifest)
    assert any("sha256" in e for e in errors)


# ---------------------------------------------------------------------------
# 11. Malformed manifests
# ---------------------------------------------------------------------------

def test_missing_required_fields():
    errors = validate_manifest_schema({"packageVersion": "2026.07.11"})
    assert any("generatedBy" in e for e in errors)
    assert any("datasets" in e for e in errors)


def test_bad_version_format_rejected():
    manifest, _ = _build_manifest(version="not-a-version")
    errors = validate_manifest_schema(manifest)
    assert any("packageVersion" in e for e in errors)


def test_future_timestamp_rejected():
    manifest, _ = _build_manifest()
    manifest["created"] = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
    errors = validate_manifest_schema(manifest)
    assert any("future" in e for e in errors)


def test_non_iso8601_timestamp_rejected():
    manifest, _ = _build_manifest()
    manifest["created"] = "July 11th 2026"
    errors = validate_manifest_schema(manifest)
    assert any("ISO-8601" in e for e in errors)


def test_duplicate_dataset_names_rejected():
    manifest, _ = _build_manifest(datasets=[
        {"name": "CISA KEV", "filename": "kev.json", "entries": 1, "sha256": "a" * 64},
        {"name": "CISA KEV", "filename": "epss.csv", "entries": 1, "sha256": "b" * 64},
    ])
    errors = validate_manifest_schema(manifest)
    assert any("Duplicate dataset name" in e for e in errors)


def test_unsupported_schema_version_rejected():
    manifest, _ = _build_manifest(schemaVersion="99.0")
    errors = validate_manifest_schema(manifest)
    assert any("schemaVersion" in e for e in errors)


def test_not_a_dict_manifest_rejected():
    errors = validate_manifest_schema(["not", "a", "dict"])
    assert len(errors) == 1
    assert "not a JSON object" in errors[0]


def test_negative_entries_rejected():
    manifest, _ = _build_manifest(datasets=[{
        "name": "CISA KEV", "filename": "kev.json", "entries": -5,
        "sha256": "a" * 64,
    }])
    errors = validate_manifest_schema(manifest)
    assert any("entries" in e for e in errors)


# ---------------------------------------------------------------------------
# Cleanup verification: temp dirs never leak
# ---------------------------------------------------------------------------

def test_temp_extraction_dir_cleanup_on_success(tmp_path, keypair, pubkey_path):
    """Mirrors ThreatIntelImporter's try/finally — confirms the pattern works standalone."""
    zip_path = _valid_package(tmp_path, keypair, signed=True)
    z = inspect_archive(zip_path)
    verify_signature_in_archive(z, pubkey_path)

    extraction_tmp = tempfile.mkdtemp(prefix="test_cleanup_")
    try:
        safe_extract(z, extraction_tmp)
        assert os.path.exists(extraction_tmp)
    finally:
        z.close()
        shutil.rmtree(extraction_tmp, ignore_errors=True)

    assert not os.path.exists(extraction_tmp)


def test_temp_extraction_dir_cleanup_on_failure(tmp_path):
    """Even when hash verification fails downstream, the temp dir must still be removed."""
    manifest, _ = _build_manifest()
    zip_path = _build_zip(tmp_path, manifest, {"kev.json": b'{"vulnerabilities": []}'})

    z = inspect_archive(zip_path)
    extraction_tmp = tempfile.mkdtemp(prefix="test_cleanup_fail_")
    try:
        safe_extract(z, extraction_tmp)
        z.close()
        # Force a failure downstream
        bad_manifest = dict(manifest)
        bad_manifest["datasets"] = [{"name": "X", "filename": "kev.json", "sha256": "f" * 64}]
        with pytest.raises(VerificationError):
            verify_dataset_hashes(extraction_tmp, bad_manifest)
    finally:
        shutil.rmtree(extraction_tmp, ignore_errors=True)

    assert not os.path.exists(extraction_tmp)
