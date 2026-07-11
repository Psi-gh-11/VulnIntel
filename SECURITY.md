# Offline Threat Intelligence System — Security Documentation

## 1. Threat Model

**In scope (this system defends against):**
- A malicious or corrupted package being dropped into `updates/` (accidentally
  or by an attacker with filesystem access to that folder) and imported into
  the offline VulnIntel instance.
- Tampering with dataset contents (e.g. injecting a fake CVE, altering a KEV
  entry) either in transit or after the package left the Builder.
- Replay of an old, previously-valid package to roll back intelligence data
  to a stale or previously-revoked state.
- Path traversal / zip-slip, symlink abuse, duplicate-filename confusion, and
  decompression bombs delivered via the package format itself.
- Compromise of the shared-drive upload credentials (Google Drive service
  account, OneDrive/SharePoint app registration).

**Out of scope (not defended by this system):**
- Compromise of the Builder machine itself (if an attacker has code execution
  there, they can sign anything with the legitimate private key). Protecting
  the Builder machine is an operational/physical security control, not a
  software one.
- The transfer channel between the shared drive and the offline machine's
  `updates/` folder (network share, data diode, USB, etc.) — that channel's
  security is BEL's organizational responsibility, not this codebase's.
- Confidentiality of the datasets themselves. NVD/KEV/EPSS/CWE/ATT&CK data is
  public; nothing in this pipeline is designed to keep it secret (see §5).
- Availability attacks (e.g. someone deleting `updates/`) — this system
  detects and rejects bad *content*, it does not defend the filesystem itself.

## 2. Trust Chain

```
CISA / NIST NVD / FIRST.org / MITRE   (public data sources, HTTPS + cert validation)
            │
            ▼
   Builder machine (internet-connected, holds PRIVATE key)
            │  hashes each dataset (SHA-256), builds manifest.json,
            │  signs manifest.json with RSA-4096-PSS-SHA256
            ▼
   ThreatIntel.zip  (manifest.json + manifest.sig + dataset files, unencrypted)
            │
            ▼
   Shared drive → your organization's approved transfer process → updates/
            │
            ▼
   Offline VulnIntel instance (holds PUBLIC key only)
            │  1. structural/allowlist/zip-bomb check (no extraction)
            │  2. verify manifest.sig against manifest.json using PUBLIC key
            │  3. only if verified → extract → verify per-file SHA-256 →
            │     validate schema → rollback check → atomic import
            ▼
   NVDLocal / KEVLocal / EPSSLocal / CWELocal / AttackMapping tables
```

Every dataset's integrity is anchored to the signed manifest — trust flows
from a single signature check, not from having to independently trust each
file. Break the signature and every downstream hash check becomes
meaningless (which is why signature verification runs first).

## 3. Builder Workflow (online machine)

1. Fetch datasets over HTTPS (with standard certificate validation — no
   custom trust store, no `verify=False` anywhere in the code).
2. Hash each successfully-fetched dataset (SHA-256).
3. Build `manifest.json` containing version, build number, timestamps,
   per-dataset names/hashes/counts, and a `packageHash` of the manifest
   itself.
4. Sign the manifest with the private key (resolved from `--sign-key` CLI
   arg → `PRIVATE_KEY_PATH` env var → `builder_config.json`; never a fixed
   hardcoded path).
5. Zip manifest + signature + datasets — **datasets are never encrypted**,
   only the manifest is signed (see §5 for why).
6. Only after the ZIP is fully built and signed does the upload step run,
   replacing the single `ThreatIntel.zip` on the shared drive. A failed
   upload never deletes the local ZIP.

## 4. Offline Workflow (air-gapped machine)

Runs automatically at startup, every 24h, and instantly if `watchdog` detects
a new file dropped into `updates/` while the app is running:

1. Open the ZIP. Apply a strict filename allowlist, reject duplicates/nested
   paths/symlinks, enforce size/file-count/compression-ratio limits — all
   **without extracting anything**.
2. Read `manifest.json` and `manifest.sig` directly from the unopened
   archive's bytes and verify the signature against the bundled public key.
   **If this fails, nothing is ever extracted to disk.**
3. Read the manifest (still pre-extraction) and check it isn't a rollback of
   the currently-installed version.
4. Only now: extract to a temp directory.
5. Verify every dataset's SHA-256 against the signed manifest.
6. Validate the manifest schema in full (types, ISO-8601 timestamps, no
   future dates, no duplicate dataset names, supported schema version).
7. Atomically replace `intel/current/`.
8. Import into SQLite via the existing dataset importers.
9. Archive the processed ZIP; log every stage; clean up the temp directory
   in a `finally` block regardless of outcome.

## 5. Why Digital Signatures, Not Encryption

The datasets (NVD, KEV, EPSS, CWE, ATT&CK) are all **public information** —
there is nothing to keep confidential. What matters is **authenticity and
integrity**: proving the package came from the legitimate Builder and wasn't
altered in transit. A digital signature over the manifest (whose hashes cover
every dataset file) achieves exactly that, without the operational overhead
of key-managing a symmetric encryption scheme for data that isn't secret.
Encrypting public data would add complexity and a false sense of
confidentiality without adding any real security property.

## 6. Key Management & Rotation

- The private key lives **only** on the Builder machine, under
  `builder/keys/private_key.pem`, excluded from version control via
  `.gitignore`. It is never bundled into the offline application.
- The offline application (`updater/`) ships with `public_key.pem` only.
- **To rotate keys:**
  1. Generate a new keypair (`builder/generate_keys.py`).
  2. Distribute the new `public_key.pem` to every offline instance through
     the same approved channel used for `ThreatIntel.zip` — treat the public
     key update itself as a controlled change, ideally verified out-of-band
     (e.g. checksum communicated over a separate channel) since the offline
     app has no way to verify a *new* key against anything.
  3. Once all offline instances have the new public key, start signing new
     packages with the new private key.
  4. Securely destroy the old private key.
- Rotation should also happen immediately if compromise is suspected (see §7).

## 7. Recovery Procedure If the Private Signing Key Is Compromised

1. **Stop signing** immediately — do not build or distribute any further
   packages with the compromised key.
2. **Generate a new keypair** on a clean, trusted machine.
3. **Distribute the new public key** to every offline instance via your
   approved transfer process, verified out-of-band (e.g. a checksum read
   aloud over an authenticated channel, not just included in the same
   transfer as the key itself).
4. **Audit `logs/updater.log` and `ImportHistory`** on every offline instance
   for any packages imported using the compromised key during the exposure
   window — cross-check `Package_Hash`/`Build_Number` against what the
   legitimate Builder actually produced.
5. **Treat any data imported during the exposure window as untrusted.**
   Since datasets themselves are public and non-sensitive, the real risk is
   a forged package smuggling in *fabricated* vulnerability data (e.g. a
   fake KEV entry, a suppressed real one) — review recently-changed
   KEV/NVD-derived risk scores in `Vulnerabilities`/`Enrichment` for
   anomalies during that window.
6. **Old, compromised private key must be destroyed**, not merely retired —
   don't leave it recoverable on disk or in backups of the Builder machine.
7. Resume normal operation once every offline instance has confirmed the new
   public key is installed (`updater/public_key.pem` checksum matches what
   was distributed) and the audit in step 4–5 is complete.

## 8. Known Limitations (accepted risk, not defects)

- No cert pinning on Builder HTTPS requests — standard OS trust store only.
- No Ed25519 option yet — RSA-4096-PSS-SHA256 only. Both are acceptable
  modern choices; Ed25519 would be a smaller, faster alternative if adopted
  later (would require updating both builder and updater in lockstep).
- Unsigned packages are still *accepted* (flagged, not rejected) for
  development/testing convenience — production deployments should treat any
  "Unsigned" badge on the dashboard as a signal to investigate, not ignore.
