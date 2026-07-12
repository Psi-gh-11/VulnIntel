===========================================================================
VulnIntel — Offline Threat Intelligence Builder
TESTERS_README.txt  (local, single-machine workflow)
===========================================================================

WHAT THIS IS
------------
A local tool that fetches NVD, CISA KEV, EPSS, CWE, and MITRE ATT&CK data,
packages it into a signed ZIP, and drops it directly into VulnIntel's
updates/ folder — where VulnIntel picks it up and imports it automatically.

This version is simplified for ONE person testing on ONE computer:
  - No Google Drive, no cloud accounts, no service accounts.
  - No date-stamped filenames — always the SAME filename
    (ThreatIntel-latest.zip), overwritten every run.
  - The build date, version, and build number live INSIDE the package's
    manifest.json and in logs/builder.log — not in the filename. If you
    ever want to know "when was this built," check the log, not the
    filename.
  - The whole thing lives on your machine. If someone else wants to test
    it, they get the whole project and run the same steps themselves —
    nothing to share except (optionally) the project files.


-----------------------------------------------------------------------
STEP 1 — Install dependencies
-----------------------------------------------------------------------
    pip install -r requirements.txt
    pip install requests cryptography


-----------------------------------------------------------------------
STEP 2 — (Optional but recommended) Generate a signing keypair
-----------------------------------------------------------------------
Is this required? No — the builder can produce an UNSIGNED package and it
will still import fine locally (VulnIntel's dashboard just shows an
"Unsigned" badge instead of "Signature Verified"). Signing matters when:
  - You want tamper-evidence, not just corruption-detection (SHA-256
    hashes alone catch accidental corruption; a signature also proves the
    package came from a key you trust, not just "some file").
  - You might later SHARE this zip with someone else's VulnIntel instance.

To generate a keypair:
    python builder\generate_keys.py

This creates two files under builder\keys\:
  - private_key.pem  — SECRET. Keep it. Never share it, never commit it.
  - public_key.pem   — NOT secret. Safe to share/commit.

Copy the public key into the offline importer's trusted location:
    copy builder\keys\public_key.pem updater\public_key.pem

(On one PC this is just a file copy. If you later split this across two
real machines — one online, one air-gapped — this is the ONE file that
has to physically cross that gap, via whatever transfer method your
organisation approves. Everything else stays local to each machine.)


-----------------------------------------------------------------------
STEP 3 — Create your .env file (one time)
-----------------------------------------------------------------------
Create a file named exactly ".env" inside the builder\ folder, next to
vulnintel_intel_builder.py. Contents (adjust paths to your machine):

    PRIVATE_KEY_PATH=C:\vulnintel-secrets\private_key.pem
    VULNINTEL_UPDATES_DIR=C:\path\to\VAIRP\updates

Notes:
  - PRIVATE_KEY_PATH is optional — omit it entirely to always build
    unsigned packages.
  - VULNINTEL_UPDATES_DIR is optional too — if omitted, it defaults to
    ..\updates relative to the builder\ folder (i.e. the project's own
    updates\ folder), which is almost always what you want on one PC.
  - Save this file as plain UTF-8 (in VS Code: bottom-right corner shows
    encoding — click it, "Save with Encoding" -> UTF-8, if unsure).
  - Add "builder/.env" to your .gitignore if not already there — it can
    contain a real filesystem path to your private key, which isn't
    itself secret, but there's no reason to publish it either.


-----------------------------------------------------------------------
STEP 4 — Run the builder
-----------------------------------------------------------------------
    cd builder
    python vulnintel_intel_builder.py

What happens, in order (all visible in your terminal and in
logs\builder.log):
  1. Downloads KEV, EPSS, NVD, CWE, and ATT&CK data over HTTPS.
  2. Validates and hashes each dataset (SHA-256).
  3. Builds manifest.json with today's date, a build number, and all
     dataset hashes.
  4. Signs the manifest (if PRIVATE_KEY_PATH is configured).
  5. Packages everything into ThreatIntel-latest.zip.
  6. Self-verifies the package using the SAME checks the offline importer
     will run — catches a broken build before it's ever placed in
     updates\.
  7. Places the verified package directly into updates\, OVERWRITING
     whatever was there from the previous run. There is always exactly
     one file in updates\ — minimal storage, trivial to reason about.

If any single dataset source is temporarily down, the builder logs it and
continues with whatever else succeeded — it only fails completely if
EVERY source fails.


-----------------------------------------------------------------------
STEP 5 — Verify it worked
-----------------------------------------------------------------------
    dir updates\ThreatIntel-latest.zip
    type logs\builder.log

Look for these lines near the end of the log:
    package created: ...
    self-verification passed: package is importable by the offline updater as built
    package placed in updates dir (overwriting any previous file): ...


-----------------------------------------------------------------------
STEP 6 — Run VulnIntel and confirm the import
-----------------------------------------------------------------------
    cd ..\backend
    python main.py

VulnIntel checks updates\ automatically at startup (and again every 24
hours, and instantly if a new file is dropped in while it's already
running). Open http://127.0.0.1:5000/intel after logging in — you should
see the package's version, build number, dataset counts, and integrity
status with zero manual clicks.


-----------------------------------------------------------------------
STEP 7 — Automate it (optional): run once every 24 hours
-----------------------------------------------------------------------
You don't have to run Step 4 manually every day. Set up a scheduled task
that runs the exact same command once every 24 hours, and it will
automatically build a fresh package and overwrite the old one in
updates\ — VulnIntel will then pick that up on its own next startup/poll.

Windows Task Scheduler:
  1. Open Task Scheduler -> Create Task.
  2. General tab: name it "VulnIntel Intel Builder".
  3. Triggers tab -> New -> Daily, pick a time, recur every 1 day.
  4. Actions tab -> New -> Start a program:
       Program/script:   C:\path\to\venv\Scripts\python.exe
       Add arguments:    vulnintel_intel_builder.py
       Start in:         C:\path\to\VAIRP\builder
  5. Save.

From this point on, the whole pipeline is hands-off: builder runs daily,
overwrites ThreatIntel-latest.zip in updates\, VulnIntel imports it
automatically. Nobody has to remember to do anything.


-----------------------------------------------------------------------
IF YOU WANT TO SHARE THE ZIP WITH SOMEONE ELSE LATER
-----------------------------------------------------------------------
This is the one case where signing (Step 2) actually matters. If you skip
signing, the recipient's VulnIntel will still import the file (it's still
protected by SHA-256 hashes against accidental corruption), but it'll be
flagged "Unsigned" on their dashboard — meaning there's no proof the file
came from you rather than being tampered with in transit. If you want
that guarantee, generate the keypair, sign your builds, and separately
send them your public_key.pem (once) so their instance can verify your
signature going forward.


-----------------------------------------------------------------------
FOR ANYONE ELSE WHO WANTS TO TEST THIS THEMSELVES
-----------------------------------------------------------------------
There is nothing to "hand over" except the project itself. Give them the
whole VulnIntel/VAIRP folder (or a fresh clone/zip of it) and have them
repeat Steps 1-6 on their own machine. Each person's keys, .env, and
updates\ folder are entirely local to their own setup — nothing is
shared between testers unless they deliberately choose to (see the
section above).


-----------------------------------------------------------------------
QUICK TROUBLESHOOTING
-----------------------------------------------------------------------
"No signing key resolved" but you don't want signing:
    This is only a hard error if --require-signing was passed or
    VULNINTEL_REQUIRE_SIGNING=1 is set. Otherwise, no key just means an
    unsigned build — that's expected and fine.

".env values not being picked up":
    Confirm .env sits in the SAME folder as vulnintel_intel_builder.py
    (builder\), confirm no leftover real environment variable is
    overriding it:
        echo $env:PRIVATE_KEY_PATH
    (should print nothing if you intend .env to be the only source)

"Signing key not found at <path>":
    The path in .env doesn't match where the file actually is. Confirm
    with:
        Test-Path "<path from .env>"
    It must print True before the builder will find it.

Nothing in updates\ after a run:
    Check logs\builder.log for "dataset fetch failed" on every source —
    if every single dataset failed (e.g. no internet), the builder
    correctly refuses to build an empty package rather than writing
    something useless into updates\.

===========================================================================
End of TESTERS_README.txt
===========================================================================
