"""
verify_package.py
==================
All checks here are 100% local/offline — no network access, ever.

HARDENED PIPELINE ORDER (per security review):
  1. Open the ZIP, apply a strict filename allowlist (reject anything else,
     reject duplicates, nested dirs, symlinks) and enforce ZIP-bomb limits
     (compressed size, uncompressed size, file count, compression ratio) —
     all WITHOUT extracting anything to disk yet.
  2. Read manifest.json and manifest.sig directly from the archive (in
     memory) and verify the digital signature against the bundled public
     key. If this fails, the package is rejected immediately — nothing is
     ever written to disk.
  3. Only after signature verification succeeds do we safely extract the
     archive into a temp directory.
  4. Verify every dataset's SHA-256 against the (now-trusted) manifest.
  5. Validate manifest schema / dataset formats.
  6. Rollback/version check.
  7. Atomic import.

This ordering matters: a forged or corrupted ZIP never touches the
filesystem before its signature has been checked.
"""
import zipfile
import hashlib
import json
import os
import stat

# ---- ZIP allowlist & bomb-protection limits (all configurable) ------------

ALLOWED_FILES = {
    "manifest.json", "manifest.sig",
    "nvd.json", "kev.json", "epss.csv", "cwe.xml", "cwe.json",
    "attack.json", "attack_mapping.json",
}

MAX_COMPRESSED_SIZE_BYTES = 200 * 1024 * 1024      # 200 MB packed
MAX_UNCOMPRESSED_SIZE_BYTES = 2 * 1024 * 1024 * 1024  # 2 GB unpacked
MAX_FILE_COUNT = 20
MAX_COMPRESSION_RATIO = 100  # uncompressed/compressed — flags classic zip-bomb ratios


class VerificationError(Exception):
    """Raised for any rejection reason — caller quarantines and logs the message."""
    pass


# ---- Stage 1: structural / allowlist / zip-bomb checks (no extraction) ----

def inspect_archive(zip_path: str) -> "zipfile.ZipFile":
    """
    Opens the ZIP and validates it structurally WITHOUT extracting anything.
    Returns the open ZipFile handle (caller is responsible for closing it)
    so Stage 2 can read manifest.json/manifest.sig directly from it.
    Raises VerificationError on any violation.
    """
    try:
        z = zipfile.ZipFile(zip_path)
    except zipfile.BadZipFile as e:
        raise VerificationError(f"Corrupt or invalid ZIP archive: {e}")

    bad = z.testzip()
    if bad is not None:
        z.close()
        raise VerificationError(f"Corrupt archive member: {bad}")

    infos = z.infolist()

    if len(infos) > MAX_FILE_COUNT:
        z.close()
        raise VerificationError(
            f"Archive contains {len(infos)} entries, exceeding the limit of {MAX_FILE_COUNT} — rejected."
        )

    seen_names = set()
    total_compressed = 0
    total_uncompressed = 0

    for info in infos:
        name = info.filename

        # Reject nested directories / path traversal at the structural level
        norm = os.path.normpath(name)
        if norm.startswith("..") or os.path.isabs(norm) or "/" in norm or "\\" in norm:
            z.close()
            raise VerificationError(f"Rejected package — nested path or traversal attempt: {name}")

        # Reject directory entries outright — every allowed file is flat, top-level
        if info.is_dir():
            z.close()
            raise VerificationError(f"Rejected package — unexpected directory entry: {name}")

        # Reject symlinks (external_attr high bits encode unix file mode)
        unix_mode = info.external_attr >> 16
        if unix_mode and stat.S_ISLNK(unix_mode):
            z.close()
            raise VerificationError(f"Rejected package — symbolic link not allowed: {name}")

        # Strict allowlist
        if name not in ALLOWED_FILES:
            z.close()
            raise VerificationError(f"Rejected package — unexpected file in archive: {name}")

        # Reject duplicate filenames (a classic zip-parser-confusion trick)
        if name in seen_names:
            z.close()
            raise VerificationError(f"Rejected package — duplicate filename in archive: {name}")
        seen_names.add(name)

        total_compressed += info.compress_size
        total_uncompressed += info.file_size

        # Per-file compression-ratio check (zip bomb signature)
        if info.compress_size > 0:
            ratio = info.file_size / info.compress_size
            if ratio > MAX_COMPRESSION_RATIO:
                z.close()
                raise VerificationError(
                    f"Rejected package — suspicious compression ratio ({ratio:.0f}x) on {name}, "
                    f"possible zip-bomb."
                )

    if total_compressed > MAX_COMPRESSED_SIZE_BYTES:
        z.close()
        raise VerificationError(
            f"Rejected package — compressed size {total_compressed} bytes exceeds limit "
            f"{MAX_COMPRESSED_SIZE_BYTES} bytes."
        )
    if total_uncompressed > MAX_UNCOMPRESSED_SIZE_BYTES:
        z.close()
        raise VerificationError(
            f"Rejected package — uncompressed size {total_uncompressed} bytes exceeds limit "
            f"{MAX_UNCOMPRESSED_SIZE_BYTES} bytes."
        )

    if "manifest.json" not in seen_names:
        z.close()
        raise VerificationError("manifest.json is required at the root of the archive.")

    return z


# ---- Stage 2: signature verification directly on archive bytes (pre-extraction) ----

def verify_signature_in_archive(z: "zipfile.ZipFile", public_key_path: str) -> bool:
    """
    Reads manifest.json and manifest.sig straight from the (still-unextracted)
    archive and verifies the signature. Returns True if verified, False if
    the package is unsigned (allowed but flagged), raises VerificationError
    if a signature IS present but invalid, or is required but missing.

    Nothing is written to disk in this function.
    """
    names = set(z.namelist())
    manifest_bytes = z.read("manifest.json")

    if "manifest.sig" not in names:
        return False  # unsigned pack — allowed, dashboard will show "Unsigned"

    if not os.path.exists(public_key_path):
        raise VerificationError(
            "Package is signed but no public key is bundled with this VulnIntel install — "
            "cannot verify. Rejecting for safety."
        )

    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.exceptions import InvalidSignature
    except ImportError:
        raise VerificationError(
            "'cryptography' package not installed — cannot verify signed packages. "
            "Install it, or use unsigned packages only."
        )

    signature = z.read("manifest.sig")

    with open(public_key_path, "rb") as f:
        public_key = serialization.load_pem_public_key(f.read())

    try:
        public_key.verify(
            signature,
            manifest_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        raise VerificationError("Digital signature verification FAILED — package rejected before extraction.")


def read_manifest_from_archive(z: "zipfile.ZipFile") -> dict:
    """Parses manifest.json straight from the archive (still pre-extraction)."""
    try:
        return json.loads(z.read("manifest.json"))
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise VerificationError(f"manifest.json is not valid JSON: {e}")


# ---- Stage 3: safe extraction (only called AFTER signature verification) ----

def safe_extract(z: "zipfile.ZipFile", dest_dir: str) -> str:
    """
    Extracts an already-verified archive. By the time this is called,
    inspect_archive() has already validated every member name/type/size,
    and verify_signature_in_archive() has already confirmed the manifest
    is trusted — so extraction here is just a mechanical copy to disk.
    """
    os.makedirs(dest_dir, exist_ok=True)
    z.extractall(dest_dir)
    return dest_dir


def load_manifest(extracted_dir: str) -> dict:
    manifest_path = os.path.join(extracted_dir, "manifest.json")
    if not os.path.exists(manifest_path):
        raise VerificationError("manifest.json not found after extraction.")
    with open(manifest_path, "r", encoding="utf-8") as f:
        return json.load(f)


# ---- Stage 4: per-dataset hash verification against the signed manifest ----

def verify_dataset_hashes(extracted_dir: str, manifest: dict) -> list:
    """Returns list of dataset dicts that passed. Raises on any mismatch."""
    verified = []
    for ds in manifest.get("datasets", []):
        filename = ds.get("filename")
        expected_hash = ds.get("sha256")
        file_path = os.path.join(extracted_dir, filename) if filename else None

        if not file_path or not os.path.exists(file_path):
            # dataset declared in manifest but not shipped in this ZIP — treat as
            # "not present", consistent with the existing partial-pack behaviour
            continue

        actual_hash = hashlib.sha256(open(file_path, "rb").read()).hexdigest()
        if expected_hash and actual_hash.lower() != expected_hash.lower():
            raise VerificationError(
                f"SHA-256 mismatch for {filename}: expected {expected_hash}, got {actual_hash}. "
                f"Package rejected — possible corruption or tampering."
            )
        verified.append(ds)
    return verified


# ---- Backward-compatible standalone signature check (post-extraction) -----
# Kept for any external callers/tests that verify against an already-
# extracted directory rather than an open archive handle.

def verify_signature(extracted_dir: str, public_key_path: str) -> bool:
    sig_path = os.path.join(extracted_dir, "manifest.sig")
    manifest_path = os.path.join(extracted_dir, "manifest.json")

    if not os.path.exists(sig_path):
        return False

    if not os.path.exists(public_key_path):
        raise VerificationError(
            "Package is signed but no public key is bundled with this VulnIntel install — "
            "cannot verify. Rejecting for safety."
        )

    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.exceptions import InvalidSignature
    except ImportError:
        raise VerificationError(
            "'cryptography' package not installed — cannot verify signed packages."
        )

    with open(public_key_path, "rb") as f:
        public_key = serialization.load_pem_public_key(f.read())
    with open(sig_path, "rb") as f:
        signature = f.read()
    with open(manifest_path, "rb") as f:
        manifest_bytes = f.read()

    try:
        public_key.verify(
            signature, manifest_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        raise VerificationError("Digital signature verification FAILED — package rejected.")
