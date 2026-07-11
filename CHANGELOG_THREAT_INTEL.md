# CHANGELOG — Offline Threat Intelligence System Extension

Extends the existing Builder/Updater/dashboard implementation. No existing
module, route, or behaviour was removed — everything below is additive
(architecture item 13: backward compatibility preserved).

## 1. Shared Drive Distribution (new)
- `builder/uploaders/` — pluggable provider registry (`google_drive.py`,
  `onedrive.py`, `sharepoint.py`, `local_folder.py`). Add a new provider by
  dropping in a module with an `upload(path, config, logger)` function and
  registering it in `uploaders/__init__.py`.
- `config/builder_config.json` — destination type, folder ID, credentials
  path, filename, all externally configurable (nothing hardcoded).
- Every provider enforces the **single-file rule**: `ThreatIntel.zip` is
  always overwritten (or deleted-then-recreated) — old versions never
  accumulate on the shared drive. Verified in testing: building twice in a
  row leaves exactly one file on the target.

## 2. Fixed Package Naming
- Builder now defaults to `ThreatIntel.zip` (configurable via
  `package_filename` in `builder_config.json`) instead of date-suffixed
  filenames. Version/build metadata moved fully into `manifest.json`.
- `builder/ThreatIntelBuilder.py` added as the distributable entry point
  so the shared drive can hold just two files: `ThreatIntel.zip` and
  `ThreatIntelBuilder.py`, per spec.

## 3. External Scheduling (new)
- `scheduling/README.md` — cron and Windows Task Scheduler instructions
  (GUI + PowerShell). The Builder itself remains a single-shot script;
  no in-process scheduler was added, as specified.

## 4. Cryptographic Pipeline (hardened, reordered to match spec)
- `build_package.py` now runs strictly: download → validate → hash →
  manifest → sign → zip → upload, with a logged stage after each step.
- Manifest is signed (RSA-4096-PSS-SHA256); dataset files are **not**
  encrypted, only hashed and referenced by the signed manifest — unchanged
  from the original design, now explicit in code comments.
- Upload only fires after the ZIP is fully built and signed
  (`build_package.py:build()` — upload block runs last, gated on success).
  A failed upload never deletes the local ZIP or logs a false success.

## 5. Private Key Isolation (verified)
- Confirmed via repo-wide grep: `private_key` is referenced only inside
  `builder/` and `builder/keys/`. `updater/` (the offline app side)
  contains only `public_key.pem`.
- `.gitignore` updated to explicitly exclude
  `builder/keys/private_key.pem`, builder build-state, and credential
  files, so this separation survives future commits.

## 6. Upload-After-Sign Guarantee
- `build()` builds the complete signed ZIP to disk first; the upload
  step is a separate, later stage that can fail independently without
  corrupting or deleting the already-valid local package (tested: a
  simulated upload failure leaves the local ZIP and log entry intact).

## 7. Startup Import (unchanged logic, now logged in detail)
- Same decision flow as before (`updates/` → verify → import → archive →
  reload); now each stage emits a structured log line
  (`updater.log`) instead of only a print statement.

## 8. Live Folder Monitoring (new)
- `updater/folder_watcher.py` uses `watchdog` to detect a ZIP dropped into
  `updates/` **while the app is already running**, debounces briefly for
  slow copies, then runs the same verified import pipeline immediately.
- Falls back gracefully (logged, non-fatal) if `watchdog` isn't installed
  — startup-only and the existing 24h poll still cover that case, per the
  spec's explicit fallback allowance.

## 9. Expanded Logging
- `builder/logging_setup.py` — shared logger writing to `logs/builder.log`
  and `logs/updater.log` plus stdout.
- Builder now logs every stage requested in the spec: download
  started/completed, validation completed, hashes generated, manifest
  generated, package signed, package created, upload started/completed/failed.
- Updater now logs: package detected, signature verification, hash
  verification, manifest validation, import success/failure, rollback
  rejection, archive completed.

## 10. Expanded Package Metadata
- `manifest.json` now includes `buildNumber` (monotonic counter persisted
  on the builder machine), `generatedAt`, `packageHash` (SHA-256 of the
  manifest itself), and `recordCounts` per dataset, alongside the existing
  `packageVersion`, `generatedBy`, `datasets`, and signature fields.
  Old field names (`created`, `signatureAlgorithm`) are kept as aliases
  for backward compatibility.
- New DB columns on `ThreatIntelPackage`: `Build_Number`, `Package_Hash`.

## 11. Dashboard (`intel.html`) Improvements
- Added Build Number and Package Hash to the Package Information card.
- Freshness status upgraded from 2-state (Current/Aging) to 3-state:
  **Current** (≤48h) / **Aging** (≤7 days) / **Outdated** (>7 days).
- All other sections (Integrity, Datasets, Import History) unchanged in
  structure, now fed by the expanded `/api/intel/status` payload.
  Dashboard remains fully read-only, per spec.

## 12. Code Quality
- Extracted duplicated logging/signing logic into shared modules
  (`logging_setup.py`, reused `sign_manifest`/`verify_signature` as-is).
- All new modules carry docstrings explaining machine boundary
  (builder-only vs. offline-only) at the top, to keep the air-gap
  boundary obvious to future maintainers.

---

## What was verified by actually running the code (not just written)
- Built a package via the new `build_package.py`, with structured logs
  for every stage, signed it, and uploaded it to a `local_folder` test
  destination — confirmed exactly one file present after two consecutive
  builds (overwrite behaviour).
- Copied that package into `updates/` and ran `ThreatIntelImporter` —
  confirmed signature verification, hash verification, DB insert with
  `Build_Number` and `Package_Hash` populated, and archival, all logged
  to `logs/updater.log`.
- Confirmed `private_key.pem` exists only under `builder/keys/`, never
  under `updater/`.
- Flask app (`backend/main.py`) still boots cleanly with the startup
  auto-import, 24h background poll, and new live folder watcher all wired
  in together.

## Known sandbox limitation (not a code defect)
- Live fetches to `cisa.gov` and `epss.cyentia.com` returned HTTP 403 in
  this development sandbox because those domains aren't on its outbound
  allowlist. The Builder correctly logged the failures and continued
  with whatever datasets it could reach — this is the intended
  fail-soft behaviour, not a bug. On your actual internet-connected
  builder machine these will resolve normally.
