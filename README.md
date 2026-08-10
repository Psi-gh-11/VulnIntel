# VulnIntel – AI-Powered Vulnerability Intelligence, Risk Prioritization & Security Analytics Platform

![Python](https://img.shields.io/badge/Python-3.12-blue)
![Flask](https://img.shields.io/badge/Framework-Flask-black)
![AI Model](https://img.shields.io/badge/AI-Local%20Offline%20Inference-orange)
![Security](https://img.shields.io/badge/Security-Vulnerability%20Intelligence-red)
![Offline](https://img.shields.io/badge/Deployment-100%25%20Offline-success)

VulnIntel is a secure, Flask-based vulnerability intelligence platform built to automatically parse, enrich, prioritize, and report on security scan results. It takes the raw, messy output of tools like Nmap, OWASP ZAP, and Burp Suite, and turns it into a clean, prioritized, human-readable picture of an organization's security risk — complete with AI-generated explanations and remediation guidance.

In simple terms: **you upload a scan report, and VulnIntel tells you what is actually dangerous, why it matters, and what to fix first — without needing to be a security expert to understand it.**

> **This is a fully offline, self-contained tool.** There is no dependency on the internet for it to function — no CDN-hosted JavaScript libraries, no cloud AI API calls, and no external servers involved in generating results. Every library (Chart.js, Lucide icons), the database (SQLite), and the AI model (run through a local Ollama instance) all run **on the same machine** as the application. This makes VulnIntel suitable for security-sensitive environments — such as internal enterprise networks, air-gapped labs, or classified/restricted setups — where scan data must never leave the local system.

---

## Table of Contents

1. [What This Tool Actually Does](#what-this-tool-actually-does)
2. [Project Highlights](#project-highlights)
3. [Why This Matters in a VAPT Workflow](#why-this-matters-in-a-vapt-workflow)
4. [System Requirements](#system-requirements)
5. [Features](#features)
6. [Supported File Formats](#supported-file-formats)
7. [System Architecture](#system-architecture)
8. [End-to-End Process Flow](#end-to-end-process-flow)
9. [Backend Functionality Explained in Detail](#backend-functionality-explained-in-detail)
10. [Local AI Model — Ollama & Qwen2.5:1.5b](#local-ai-model--ollama--qwen251.5b)
11. [Security Features](#security-features)
12. [API Integration (Local & External)](#api-integration-local--external)
13. [Installation](#installation)
14. [Running the Project](#running-the-project)
15. [Application Pages](#application-pages)
16. [What This Tool Can and Cannot Do](#what-this-tool-can-and-cannot-do)
17. [Accuracy, Confidence & Performance Numbers](#accuracy-confidence--performance-numbers)
18. [Advantages](#advantages)
19. [Disadvantages / Known Limitations](#disadvantages--known-limitations)
20. [Strengths](#strengths)
21. [Weaknesses](#weaknesses)
22. [Use Cases](#use-cases)
23. [How Worth Using Is This Tool](#how-worth-using-is-this-tool)
24. [Future Scope](#future-scope)
25. [File Structure](#file-structure)
26. [Testing](#testing)
27. [License](#license)
28. [Contribution](#contribution)
29. [Acknowledgements](#acknowledgements)
30. [Developer & Author](#developer--author)

---

## What This Tool Actually Does

In a real-world Vulnerability Assessment and Penetration Testing (VAPT) engagement, a security analyst typically runs multiple scanning tools (Nmap for network/port scanning, OWASP ZAP or Burp Suite for web application scanning, plus tools like Nikto, OpenVAS, or SQLMap). Each of these tools produces its **own** output format, its **own** severity labels, and its **own** way of describing the same underlying issue. Manually going through all of these reports, cross-referencing CVEs, checking exploitability, deciding what is truly urgent, and then writing a client-ready report can take an analyst several hours to days — especially on large scopes.

VulnIntel automates that entire middle stretch of the workflow. It does **not** replace the scanning tools themselves (it does not run Nmap or ZAP for you), but it automates almost everything that happens **after** a scan is completed:

- Reading and understanding scan output files (parsing)
- Standardizing different tools' data into one common structure (normalization)
- Removing duplicate findings that multiple tools reported (deduplication)
- Enriching each finding with public vulnerability intelligence (CVE description, CVSS score, exploit-prediction score, known-exploited-vulnerability status)
- Calculating a single, explainable risk score per finding
- Using a local AI model to explain vulnerabilities and suggest fixes in plain language
- Grouping findings by root cause, so ten related alerts can be fixed with one action
- Producing dashboards, alerts, and downloadable reports

---

## Project Highlights

- Multi-scanner vulnerability ingestion (Nmap, ZAP, Burp, and generic others)
- Automated parsing, validation, and normalization pipeline
- Threat intelligence enrichment (CVE, CVSS, EPSS, KEV) — usable fully offline using locally imported datasets
- Local, offline AI analysis (no cloud dependency, no data leaves the machine)
- Deterministic, explainable, weighted risk-scoring engine
- Root Cause Analysis engine that clusters related findings together
- Fix Impact Simulation — see the risk reduction *before* actually fixing anything
- Scan Completeness Analyzer — tells you if the *original* scan itself was thorough enough
- Parser Verification Framework — validates that no data was silently lost during parsing
- Interactive dashboards, alerts, asset tracking, and history views
- Professional HTML/PDF report generation
- Secure authentication system with OTP-based verification
- Attack Path Graph feature to visualize and diagnose multi-step/supply-chain attack scenarios

---

## Why This Matters in a VAPT Workflow

A typical VAPT process has three broad phases: **Scanning**, **Analysis & Triage**, and **Reporting**. VulnIntel is purpose-built to automate the second and third phases:

| VAPT Phase | Done Manually (Traditional) | Done by VulnIntel |
|---|---|---|
| Scanning | Analyst runs Nmap/ZAP/Burp/etc. | *(Out of scope — user still runs their own scans)* |
| Parsing scan output | Manually reading raw XML/JSON | Fully automated, multi-format parser engine |
| Cross-tool deduplication | Manual comparison across tool reports | Automated deduplication engine |
| CVE / risk lookup | Manually checking NVD, EPSS, KEV sites | Automated enrichment pipeline |
| Prioritization | Analyst's judgement, spreadsheets | Weighted, explainable risk-scoring engine |
| Explaining findings to non-technical stakeholders | Analyst writes explanations manually | Local AI-generated plain-language summaries |
| Grouping related issues | Manual pattern recognition | Root Cause Analysis engine |
| Report writing | Hours of manual formatting | One-click professional HTML/PDF report |

This means the tool's biggest contribution to a VAPT process is **cutting down triage and reporting time**, not replacing the actual security testing itself.

---

## System Requirements

### Minimum Requirements

- Python 3.10+
- 4 GB RAM (8 GB recommended for AI features)
- 2 CPU cores minimum
- Windows / Linux / macOS
- SQLite (default, file-based database — no separate database server needed)

### Recommended Setup

- 8–16 GB RAM (for smoother local AI inference)
- GPU optional (significantly speeds up AI inference if available)
- SSD storage (faster read/write for scan files and database)

---

## Features

### Core Features

- Scan report upload and background processing (non-blocking, so the UI stays responsive during large scans)
- Multi-format, plugin-based vulnerability parsing engine
- Unified, normalized data model across all scanner types
- Deterministic risk scoring and severity classification
- Scan history tracking with per-scan status and coverage stage
- Deduplication of repeated findings across scanners

### AI Features (Local, Offline)

- Local AI-based vulnerability explanations, in plain English
- Attack impact analysis
- Remediation suggestions tailored to each finding
- Executive summaries suitable for non-technical stakeholders
- No external AI API dependency for core analysis — everything runs through a locally hosted Ollama model

### Intelligence Enrichment

- CVE lookup (NVD — National Vulnerability Database)
- CVSS scoring
- EPSS probability scoring (likelihood of real-world exploitation)
- CISA KEV database mapping (flags vulnerabilities that are *actively* being exploited in the wild)
- All of the above can also be imported and used **entirely offline** through the built-in Threat Intelligence Manager, which lets a user pre-load NVD/EPSS/KEV datasets as local files instead of calling live APIs

### Analysis Engines

- **Normalization Engine** — standardizes different vendors' product/OS/protocol names into one canonical form (so "Apache", "apache2", and "Apache HTTP Server" are all recognized as the same product)
- **Confidence Engine** — scores how reliable each individual finding is, based on signals like CVE presence, NVD match, KEV confirmation, and whether multiple scanners reported the same issue
- **Correlation Engine** — merges findings from different scanners that point to the same host/service into one unified profile
- **Root Cause Engine** — groups multiple individual findings under one shared underlying cause (e.g., "outdated software," "weak TLS," "missing security headers")
- **Remediation / Fix Impact Engine** — simulates how much total risk would be reduced if a specific root cause or product were fixed, without touching real data
- **Scan Completeness Analyzer** — checks whether the *original* scan (e.g., the Nmap scan itself) used a comprehensive set of techniques, and tells the user what they may be missing
- **Parser Verification Framework** — cross-checks the raw scan file against what was actually extracted, so nothing is silently dropped without the analyst being told

### Reporting

- HTML report generation
- Professional, structured security report templates
- Export-ready vulnerability summaries (daily export, monthly automated email reports)
- Preview reports directly in-browser before downloading

---

## Supported File Formats

| Scanner Tool | Format | Type |
|---|---|---|
| Nmap | XML | Network / port scan |
| OWASP ZAP | XML | Web application vulnerability scan |
| Burp Suite | XML | Web application scan |
| Nikto / OpenVAS / SQLMap / Other | XML or JSON | Generic vulnerability data |

Only `.xml` and `.json` file extensions are accepted by the upload validator — this is a deliberate security control to prevent arbitrary or malicious file uploads. Files are also checked for well-formed structure before they are trusted by the parsing engine.

---

## System Architecture

```text
                              ┌────────────────────────────┐
                              │           USER               │
                              │  (Security Analyst / Client)  │
                              └──────────────┬────────────────┘
                                             │
                                             ▼
                              ┌────────────────────────────┐
                              │        FLASK WEB APP         │
                              │  (Routes, Sessions, Views)    │
                              └──────────────┬────────────────┘
                                             │
                     ┌───────────────────────┼───────────────────────┐
                     ▼                       ▼                       ▼
        ┌─────────────────────┐  ┌─────────────────────┐  ┌─────────────────────┐
        │  AUTHENTICATION      │  │  FILE UPLOAD +        │  │  DASHBOARD / ALERTS/  │
        │  LAYER (bcrypt +     │  │  VALIDATION LAYER      │  │  REPORTS / HISTORY /  │
        │  Sessions + OTP)      │  │  (.xml / .json only)   │  │  SETTINGS / ASSETS     │
        └─────────────────────┘  └───────────┬─────────────┘  └───────────┬─────────────┘
                                              │                            │
                                              ▼                            │
                              ┌─────────────────────────────┐              │
                              │     PARSER PLUGIN LAYER       │              │
                              │ (Nmap / ZAP / Burp / Other)   │              │
                              └───────────────┬───────────────┘              │
                                              ▼                              │
                              ┌─────────────────────────────┐              │
                              │   NORMALIZATION ENGINE +      │              │
                              │   DEDUPLICATION + PARSER       │              │
                              │   VERIFICATION FRAMEWORK        │              │
                              └───────────────┬───────────────┘              │
                                              ▼                              │
                              ┌─────────────────────────────┐              │
                              │  THREAT INTEL ENRICHMENT       │              │
                              │  (NVD, EPSS, CISA KEV —        │              │
                              │   local cache or offline data) │              │
                              └───────────────┬───────────────┘              │
                                              ▼                              │
                              ┌─────────────────────────────┐              │
                              │   RISK SCORING ENGINE          │              │
                              │  (CVSS + EPSS + KEV + Confidence│              │
                              │   + Exposure + Asset Criticality)│              │
                              └───────────────┬───────────────┘              │
                                              ▼                              │
                              ┌─────────────────────────────┐              │
                              │  LOCAL AI LAYER (Ollama)        │◄─────────────┘
                              │  Qwen2.5:1.5b (or higher model) │
                              │  Runs 100% on local machine     │
                              └───────────────┬───────────────┘
                                              ▼
                              ┌─────────────────────────────┐
                              │        SQLITE DATABASE          │
                              │  (Findings, Enrichment, Users,   │
                              │   Scans, Activity Logs, Cache)   │
                              └───────────────┬───────────────┘
                                              ▼
                              ┌─────────────────────────────┐
                              │  ROOT CAUSE + CORRELATION +      │
                              │  ASSET + REMEDIATION ENGINES      │
                              └───────────────┬───────────────┘
                                              ▼
                              ┌─────────────────────────────┐
                              │  DASHBOARD, ALERTS, REPORTS,      │
                              │  ATTACK PATH GRAPH (frontend)     │
                              │  Chart.js + Lucide — served         │
                              │  locally, no CDN required           │
                              └─────────────────────────────┘
```

**In plain terms:** the user logs in, uploads a scan file, and the Flask app hands that file down through a chain of specialized engines — each one doing a single job (parsing, cleaning, enriching, scoring, explaining, storing) — before finally showing everything back to the user through dashboards, alerts, and reports.

---

## End-to-End Process Flow

This is what happens, step by step, from the moment a scan file is uploaded to the moment a report is ready:

```text
 1. UPLOAD
    User uploads a .xml / .json scan report (Nmap, ZAP, Burp, or Other)
              │
              ▼
 2. VALIDATION
    File type + structure is checked before anything is trusted
              │
              ▼
 3. BACKGROUND PROCESSING STARTS
    Scan status is set to "Processing" — user can keep using the app
              │
              ▼
 4. PARSER VERIFICATION (Step 0)
    Raw file is checked BEFORE parsing — counts hosts/services detected
              │
              ▼
 5. SCAN COMPLETENESS CHECK
    Checks whether the ORIGINAL scan itself was thorough
    (e.g., did Nmap use -sV, -O, -sC, --script vuln, full port range?)
              │
              ▼
 6. PARSING
    The correct plugin (Nmap / ZAP / Burp / Other) reads the file and
    extracts raw findings (host, port, service, CVE, description, etc.)
              │
              ▼
 7. DEDUPLICATION
    Duplicate findings (same host+port+CVE reported more than once)
    are merged into a single entry
              │
              ▼
 8. NORMALIZATION
    Product names, OS names, and protocols are standardized into a
    single canonical form so later engines can group things correctly
              │
              ▼
 9. STORAGE
    Each finding is written to the SQLite database as a Vulnerability record
              │
              ▼
10. THREAT INTELLIGENCE ENRICHMENT (parallelized, up to 6 at once)
    For every finding with a CVE:
      → Look up CVE description (NVD)
      → Look up EPSS exploitation-probability score
      → Check CISA KEV list (is it actively exploited right now?)
              │
              ▼
11. RISK SCORING
    A weighted, deterministic score (0–100) is calculated per finding using:
    CVSS, EPSS, KEV status, exploit availability, confidence, exposure,
    asset criticality, and estimated business impact
              │
              ▼
12. AI ANALYSIS (parallelized, up to 3 at once)
    The local Ollama model generates:
      → A plain-language explanation of the vulnerability
      → A specific remediation recommendation
              │
              ▼
13. FINALIZATION
    Severity counts are tallied, scan status is set to "Complete"
              │
              ▼
14. CROSS-FINDING INTELLIGENCE (available on demand)
      → Correlation Engine merges multi-scanner evidence per host
      → Root Cause Engine clusters related findings by shared cause
      → Remediation Engine simulates the risk reduction of fixing a cause
      → Asset Engine builds a health profile per host across all scans
              │
              ▼
15. OUTPUT
    Results are shown through the Dashboard, Alerts, Attack Path Graph,
    History, and downloadable/previewable HTML & PDF Reports
```

---

## Backend Functionality Explained in Detail

The backend is a Flask application (`backend/main.py`) that coordinates several purpose-built Python modules. Here is what each major backend component actually does:

### 1. `main.py` — The Application Core
Handles all web routes (login, signup, dashboard, upload, analyze, reports, alerts, settings, etc.), session-based authentication, and kicks off the background enrichment pipeline as soon as a file is uploaded, so the user isn't stuck waiting on a loading screen.

### 2. `file_validator.py` — Upload Gatekeeper
Before any file is trusted, it is checked for a valid extension (`.xml` or `.json` only) and structural validity. This exists specifically to prevent malicious or malformed files from ever reaching the parsing engine.

### 3. Parser Plugin Layer (`parsers/`)
Each scanner type has its own dedicated parser (`nmap_parser.py`, `zap_parser.py`, `burp_parser.py`, `other_parser.py`), all implementing a common `BaseParser` interface (`can_parse()` and `parse()`). This plugin-based design means support for a brand-new scanner tool can be added later without touching any existing code — you simply drop in a new plugin.

- **Nmap parser** reads `<host>`, `<port>`, `<service>`, and NSE `<script>` output (like the `vulners` script) to extract IPs, open ports, running services/versions, and any CVEs Nmap's own scripts already found.
- **ZAP / Burp parsers** read the web-application-scan XML structure to extract alerts, affected URLs, risk ratings, and descriptions.
- **Other parser** provides a flexible fallback for tools like Nikto, OpenVAS, and SQLMap that don't have a dedicated plugin yet.

### 4. `services/normalization_engine.py` — Standardization
Different tools describe the same software differently ("Apache," "apache2," "Apache HTTP Server"). This engine maps all known variants to one **canonical** product/OS/protocol name *before* the data is stored, so that later features like correlation and root-cause clustering can accurately group related findings.

### 5. `services/parser_validator.py` — Parser Verification Framework
Independently re-checks the raw scan file against what the parser actually extracted (hosts detected vs. hosts parsed, services detected vs. services parsed). If the parser silently dropped data, this framework flags it — so an analyst never unknowingly works from an incomplete picture.

### 6. `services/scan_completeness.py` — Scan Completeness Analyzer
This is different from parser verification — it checks whether the **original scan itself** was comprehensive. For Nmap, it checks for evidence of service/version detection (`-sV`), OS detection (`-O`), NSE script scanning (`-sC`/`--script`), vulnerability scripts, SSL/TLS enumeration, full port range scanning (`-p-`), and UDP scanning (`-sU`), then reports a coverage percentage with specific recommendations on what the analyst should re-run.

### 7. `enrichment.py` — The Heart of the Pipeline
This module is called in a background thread right after upload and does the heaviest lifting:
- Deduplicates findings so the same issue reported by multiple scanners is not counted twice
- Fetches CVE descriptions from NVD, EPSS exploitation-probability scores, and cross-checks the CISA KEV list
- Calculates each finding's final Risk Score using the weighted formula described below
- Calls the local AI model (Ollama) to generate a plain-language summary and remediation advice for each finding
- Writes everything back to the database and updates the scan's live status/stage so the frontend can show real-time progress

### 8. The Risk Scoring Formula
Risk is calculated using a **transparent, deterministic formula** — not a black box. Each finding's score (0–100) is built from weighted components:

| Component | Weight | What It Represents |
|---|---|---|
| CVSS Score | 36% | Technical severity of the vulnerability |
| EPSS Score | 22% | Real-world probability of exploitation |
| KEV Status | 6% | Is it confirmed as actively exploited (CISA KEV)? |
| Exploit Availability | 4% | Bonus if KEV-listed or EPSS is high |
| Confidence | 8% | How reliable/certain this specific finding is |
| Exposure | 7% | How exposed/reachable the asset is |
| Asset Criticality | 6% | How important the affected asset is |
| Business Impact | 6% | Estimated impact if exploited |

These weighted components are combined and passed through a **soft-saturating curve**, meaning the score approaches 100 gradually rather than clipping hard — so two different "Critical" findings don't both flatten to an identical, uninformative 100/100. This keeps prioritization meaningful even among top-severity findings. A criticality multiplier (based on the scan's declared business criticality: Low/Medium/High/Critical) further adjusts the final number.

### 9. `services/confidence_engine.py` — Confidence Scoring
Every finding also receives a **confidence score**, answering "how sure are we this is real and not a false positive?" This is based on signals available fully offline: whether a CVE is present, whether it matched a local NVD record, whether CVSS data exists, whether it's KEV-confirmed, whether EPSS data was available, whether the service was clearly identified, and whether multiple different scanners reported the same finding independently (corroboration).

### 10. `services/correlation_engine.py` — Cross-Scanner Correlation
Groups all findings for the same host across different scanners into one unified host profile, merging evidence so an analyst sees "everything wrong with Host X" in one place instead of three separate scanner reports.

### 11. `services/root_cause_engine.py` — Root Cause Analysis
Instead of showing 40 individual CVE alerts, this engine clusters findings that share an underlying cause — such as **outdated software**, **weak TLS/SSL configuration**, **missing security headers**, **weak authentication**, **injection flaws**, **exposed admin interfaces**, **information disclosure**, or **SMB relay risk** — using keyword and pattern matching against each finding's description and CWE. This means one fix (e.g., "upgrade this library") can be shown to resolve many findings at once.

### 12. `services/remediation_engine.py` — Fix Impact Simulation
Lets an analyst simulate: *"If I fix this root cause (or this specific product), how much would my total risk score and critical-finding count drop?"* — without changing any real data. This helps prioritize remediation work by actual risk reduction, not just by finding count.

### 13. `services/asset_engine.py` — Asset Intelligence
Builds a running profile for every host the user has ever scanned (across all past scans, not just the current one), including a health score, total findings, KEV count, and scan history — useful for tracking whether a given machine's security posture is improving over time.

### 14. `services/threat_intel_service.py` — Offline Threat Intelligence Manager
Lets a user import NVD, EPSS, and CISA KEV datasets manually (as local files) instead of relying on live internet API calls, which is what allows the entire enrichment pipeline to keep working in a **fully air-gapped, offline environment**.

### 15. `database.py` — Persistence Layer
Manages the SQLite database schema and all read/write operations: user accounts, scans, vulnerabilities, enrichment data, activity logs, local NVD/EPSS/KEV caches, and settings. SQLite was chosen because it requires no separate database server, keeping the whole tool self-contained in a single folder.

### 16. `graph_engine.py` — Attack Path Graph
Uses the `networkx` graph library to map out potential multi-step attack paths across hosts/services — useful for visualizing supply-chain or lateral-movement style risk scenarios rather than looking at each vulnerability in isolation.

### 17. `email_service.py` — Notifications
Handles OTP delivery for account verification/password resets and optional monthly automated summary report emails, using Flask-Mail.

---

## Local AI Model — Ollama & Qwen2.5:1.5b

VulnIntel's AI layer runs entirely through **[Ollama](https://ollama.com)**, a tool that lets large language models run **locally on your own machine**, with zero data ever sent to an external server.

- **Model used during development:** `qwen2.5:1.5b` — a small, lightweight model (1.5 billion parameters) chosen specifically because it can run on modest hardware (even without a GPU) while still producing usable vulnerability explanations and remediation text.
- **Why a small model was chosen:** during development and testing, the priority was making sure the *entire pipeline* worked reliably end-to-end on typical laptop-class hardware, without requiring the user to own a high-end GPU just to try the tool.
- **This is configurable, not fixed.** The Ollama model name is read from a setting/environment variable (`OLLAMA_MODEL`), meaning any locally installed Ollama model can be swapped in without changing any code.
- **Recommendation for better results:** if the deployment machine has more RAM/VRAM available, using a **larger, more capable local model** (for example a 7B–14B class model, or the highest-parameter model your hardware can comfortably run) will noticeably improve the quality, accuracy, and depth of the AI-generated vulnerability explanations and remediation suggestions. As a rule of thumb: bigger local models generally produce more coherent and technically precise text, at the cost of slower response time and higher RAM/VRAM usage — so the right model should be chosen based on the deployment machine's available system resources.
- **Nothing about this AI layer requires internet access.** Once Ollama and a model are installed locally, the entire AI analysis stage works fully offline.

---

## Security Features

- Password hashing using `bcrypt`
- Session-based authentication (Flask-Login)
- OTP-based verification flow for sensitive account actions (signup, password change, email change, account deletion)
- Secure file upload validation (type + structural checks) to prevent arbitrary file execution
- Environment-variable-based secret management (`.env`, excluded from version control)
- Input sanitization throughout the upload and processing pipeline
- 100% local AI processing — no sensitive scan data is ever transmitted externally for AI analysis

---

## API Integration (Local & External)

VulnIntel can optionally use the following external data sources for the most up-to-date intelligence, but every one of them **also has a fully offline fallback** through the built-in local cache/import system, so the tool does not strictly require internet access to function.

### 1. NVD (National Vulnerability Database)
Used for CVE descriptions and metadata. Can be pre-loaded locally via the Threat Intelligence Manager.

### 2. EPSS (Exploit Prediction Scoring System)
Used to estimate real-world exploitation probability for a given CVE. Can be imported and cached locally.

### 3. CISA KEV Catalog
Identifies vulnerabilities that are confirmed to be actively exploited in the wild right now. Cached locally in `backend/kev_cache.json`.

### 4. Local AI (Ollama)
Used for vulnerability explanation, risk interpretation, and remediation suggestions. Runs entirely on the local machine — no cloud dependency whatsoever for core AI logic.

---

## Installation

```bash
git clone https://github.com/Psi-gh-11/VulnIntel.git
cd VulnIntel
```

### Create Virtual Environment

**Windows**
```bash
python -m venv venv
venv\Scripts\activate
```

**Linux / macOS**
```bash
python3 -m venv venv
source venv/bin/activate
```

### Install Dependencies

```bash
pip install -r requirements.txt
```

### Environment Setup

Create a file at:

```
backend/.env
```

Example `.env`:

```env
FLASK_SECRET_KEY=your_secret_key
EMAIL_ADDRESS=your_email
EMAIL_PASSWORD=your_password

NVD_API_KEY=your_key
OLLAMA_URL=http://localhost:11434/api/generate
OLLAMA_MODEL=qwen2.5:1.5b
```

> Swap `OLLAMA_MODEL` for any locally installed Ollama model — the code is not hardcoded to any single model.

---

## Running the Project

Make sure Ollama is installed and running locally with your chosen model pulled (e.g. `ollama pull qwen2.5:1.5b`), otherwise run `ollama serve` on a split terminal then:

Generate public and private key pairs (store private key in any other directory with proper security measures) and move the public key to the 'updater' directory.
(This ensures the integrity and authenticity of the newly imported ThreatIntel.zip file, hence a one-time setup only)

```bash
cd builder
python generate_keys.py
Move-Item "C:\VulnIntel\builder\keys\public_key.pem" "C:\VulnIntel\updater\public_key.pem"
```

Import the Latest Threat Intel Builder Pack ZIP File:
```bash
cd builder
python vulnintel_intel_builder.py
```

When the application starts, watchdog (windowsapi) monitors the 'updates' directory and detects changes for any new import received, then validates the zip and later extracts the contents and moves the zip to 'archive' directory and the contents of the datasets imported are projected on the 'Threat Intel' page containing the latest build.

```bash
cd backend
python main.py
```

### Access Application

```
http://127.0.0.1:5000
```

---

## Application Pages

### Landing Page (Index)
Entry point of the application with navigation to login and signup.

![Index](screenshots/Home.png)

---

### About Page
About VulnIntel — a short information page introducing what the tool does and who it's for, giving new users context before they sign up.

![About](screenshots/About1.png)
![About](screenshots/About2.png)
![About](screenshots/About3.png)

---

### Signup Page
User registration interface. Includes a live password-strength checker so users are guided towards a secure password from the moment they create their account, reducing weak-credential risk from day one.

![Signup](screenshots/SignUp1.png)
![Signup](screenshots/SignUp2.png)

---

### Login Page
Secure user authentication portal, protecting access to all scan data and reports behind a session-based login.

![Login](screenshots/Login.png)

---

### Dashboard
The main at-a-glance view of an organization's security posture. Displays:
- Total vulnerabilities
- Severity breakdown (Critical / High / Medium / Low)
- Risk metrics and overall risk trend
- Recent scan logs
- Overall findings summary

This is typically the first page an analyst checks after logging in, since it condenses everything into a quick visual summary before drilling into specifics.

![Dashboard](screenshots/Dashboard1.png)
![Dashboard](screenshots/Dashboard2.png)
![Dashboard](screenshots/Dashboard3.png)
![Dashboard](screenshots/Dashboard4.png)
![Dashboard](screenshots/Dashboard5.png)
![Dashboard](screenshots/Dashboard6.png)
![Dashboard](screenshots/Dashboard7.png)

---

### Upload Page
Upload scan reports (only `.xml` and `.json` formats are supported) from external cybersecurity testing tools for processing. Supported source tools:

- NMAP Scan
- OWASP ZAP Scan
- Burp Suite Scan
- Others — OpenVAS, Nikto, SQLMap Scan

Once uploaded, processing happens in the background, so the analyst can continue working elsewhere in the app while enrichment and AI analysis run.

![Upload](screenshots/Upload1.png)
![Upload](screenshots/Upload2.png)

---

### AI Analysis Page
Local, offline AI-powered vulnerability interpretation and remediation guidance for every finding in a scan. This is where the plain-language explanations generated by the local Ollama model are shown, alongside the technical CVE/CVSS detail — designed so both a technical engineer and a non-technical manager can understand the same finding.

![Analyze](screenshots/Analyze1.png)
![Analyze](screenshots/Analyze2.png)
![Analyze](screenshots/Analyze3.png)
![Analyze](screenshots/Analyze4.png)
![Analyze](screenshots/Analyze5.png)
![Analyze](screenshots/Analyze6.png)
![Analyze](screenshots/Analyze7.png)
![Analyze](screenshots/Analyze8.png)
![Analyze](screenshots/Analyze9.png)
![Analyze](screenshots/Analyze10.png)
![Analyze](screenshots/Analyze11.png)
![Analyze](screenshots/Analyze12.png)
![Analyze](screenshots/Analyze13.png)
![Analyze](screenshots/Analyze14.png)
![Analyze](screenshots/Analyze15.png)
![Analyze](screenshots/Analyze16.png)

---

### Alerts Page
Displays critical and high-risk vulnerability alerts that need urgent attention, so nothing severe gets buried under a long list of low-priority findings.

![Alerts](screenshots/Alerts1.png)
![Alerts](screenshots/Alerts2.png)
![Alerts](screenshots/Alerts3.png)
![Alerts](screenshots/Alerts4.png)
![Alerts](screenshots/Alerts5.png)

---

### Assets Page
Shows asset-centric view for the vulnerabilities and discloses its detailed analysis on how to safegaurd.

![Assets](screenshots/Asset1.png)
![Assets](screenshots/Asset2.png)

---

### Threat Intel Builder Page
Displays the latest imported threat intel build pack and its related details.

![Intel](screenshots/Intel1.png)
![Intel](screenshots/Intel2.png)
![Intel](screenshots/Intel3.png)
![Intel](screenshots/Intel4.png)

---

### Reports Page
Generated professional security reports with structured findings, ready to hand off to stakeholders or clients.

- Formats Supported: HTML, PDF
- Preview of reports available directly on the same page, and later as a download

![Reports](screenshots/Reports1.png)
![Reports](screenshots/Reports2.png)
![Reports](screenshots/Reports3.png)
![Reports](screenshots/Reports4.png)
![Reports](screenshots/Reports5.png)
![Reports](screenshots/Reports6.png)
![Reports](screenshots/Reports7.png)

---

### History Page
Tracks all previously uploaded scans and reports, so an analyst can go back and compare an asset's security posture over time.

![History](screenshots/History1.png)
![History](screenshots/History2.png)
![History](screenshots/History3.png)

---

### Settings Page
User configuration:
- Password change
- Email update
- Notification preferences
- Local AI model configuration (Ollama URL / model name)
- Account deletion (secured with OTP verification)

![Settings](screenshots/Settings1.png)
![Settings](screenshots/Settings2.png)
![Settings](screenshots/Settings3.png)

---

### Pytest Suite
Shows successful test-results (55/55 tests passed) of the core-functionalities of the platform duly meant for validating the tool's performance and operability.

![Pytest](screenshots/Pytest.png)
![Pytest](screenshots/Pytest1.png)
![Pytest](screenshots/Pytest2.png)

---

## What This Tool Can and Cannot Do

**It's important to be upfront about scope — this section is meant to set clear, honest expectations.**

### VulnIntel Can:
- Parse and understand Nmap, OWASP ZAP, Burp Suite, and generic XML/JSON scan output
- Automatically deduplicate and normalize findings across multiple scanners
- Enrich findings with CVE, CVSS, EPSS, and KEV data (online or from locally imported datasets)
- Calculate a transparent, explainable risk score per finding
- Generate plain-language explanations and remediation advice via a local AI model
- Cluster related findings by shared root cause
- Simulate the risk-reduction impact of a fix before it's applied
- Evaluate whether the *original scan itself* was comprehensive enough
- Track an asset's (host's) security posture across multiple scans over time
- Generate professional, downloadable HTML/PDF reports
- Run 100% offline, with no data leaving the local machine

### VulnIntel Cannot:
- Run the actual scans itself — it is a **post-processing and intelligence layer**, not a scanner. You still need Nmap/ZAP/Burp/etc. to generate the input files.
- Perform manual/exploit-based penetration testing — it does not attempt to exploit anything
- Guarantee zero false positives — confidence scoring highlights likely-reliable findings, but human validation is still recommended for critical decisions
- Replace a qualified security analyst's judgement — it is a triage/acceleration tool, not an autonomous decision-maker
- Automatically patch or fix vulnerabilities — remediation suggestions are advisory text, not automated fixes
- Scan in real time / continuously — this is a batch, file-upload-based workflow, not a live monitoring agent

---

## Accuracy, Confidence & Performance Numbers

These figures describe how the tool is *designed to behave*, based on its scoring logic and pipeline design. As with any security tool, real-world accuracy will vary depending on the quality and completeness of the input scan data.

| Metric | Approximate Value | Notes |
|---|---|---|
| Risk Score Range | 0–100 (soft-capped near 99.5) | Deterministic, explainable — never a random or opaque number |
| Confidence Scoring Range | 0–100% | Combines up to 7 weighted offline signals per finding |
| Parser Verification Coverage | Tracks hosts/services detected vs. parsed | Flags any data loss during parsing (target: 0% silent loss) |
| Scan Completeness Threshold | Flags scans below 50% technique coverage | Based on presence of key Nmap modules (`-sV`, `-O`, `-sC`, full port range, etc.) |
| Deduplication | Removes exact host+port+CVE repeats | Reduces cross-scanner noise before scoring |
| CVE Enrichment Concurrency | Up to 6 parallel lookups | Reduces enrichment wait-time on large scans |
| AI Analysis Concurrency | Up to 3 parallel Ollama calls | Balances speed against local hardware AI load |
| Supported File Types | `.xml`, `.json` only | Enforced strictly at upload for security |

> **Important honesty note:** VulnIntel does not claim a fixed, universal "% accuracy" figure for vulnerability detection, because detection accuracy is fundamentally bounded by the quality of the *original scan* (Nmap/ZAP/Burp) — VulnIntel enriches and scores what it is given; it does not independently verify ground truth on a live target. What VulnIntel *can* be measured on is its internal **confidence scoring** (how reliable a given finding likely is, 0–100%) and its **parser/scan completeness percentages**, both of which are transparent, calculated numbers rather than marketing claims.

---

## Advantages

- Massive time savings on the triage and reporting phase of a VAPT engagement
- Fully offline — ideal for sensitive/regulated/air-gapped environments
- Explainable, transparent risk scoring (not a mysterious black-box number)
- Makes technical findings understandable to non-technical stakeholders via AI summaries
- Groups related findings, reducing "alert fatigue" from long raw scan lists
- Plugin-based parser architecture makes it straightforward to add support for new scanners
- Free to run — no per-scan or per-report licensing/API cost since the AI model is local
- Cross-scan asset tracking shows security posture trends over time, not just single snapshots

---

## Disadvantages / Known Limitations

- Local AI performance depends heavily on the host machine's RAM/CPU/GPU
- Large scan files may slow down processing, especially the AI analysis stage
- No real-time/continuous scanning — this is a batch, upload-based workflow
- Limited multi-user collaboration support currently
- SQLite is not designed for large-scale, high-concurrency production deployments
- Smaller local AI models (like the default `qwen2.5:1.5b`) trade some explanation depth/accuracy for speed and low hardware requirements
- Root cause clustering relies on keyword/pattern rules, so highly unusual or non-standard finding descriptions may not be grouped as well as common ones

---

## Strengths

- Clear separation of concerns across dedicated engines (parsing, normalization, confidence, correlation, root cause, remediation, risk scoring) — easy to reason about and extend
- Background/threaded processing keeps the UI responsive during enrichment
- Strong offline-first design philosophy carried through every layer, not just the AI
- Transparent scoring formula that can be explained to an auditor or client, unlike opaque proprietary risk scores

---

## Weaknesses

- Single-node, file-based database architecture limits horizontal scalability
- AI-generated content quality is directly tied to the chosen local model's size/capability
- Currently optimized for single-analyst/small-team use rather than large enterprise multi-tenant deployment

---

## Use Case

VulnIntel is best suited for:

- Internal security teams who regularly run Nmap/ZAP/Burp scans and need a faster way to triage and report on results
- Penetration testers/VAPT consultants who want to speed up the "analysis and reporting" phase of an engagement without leaking client scan data to any third-party cloud service
- Organizations operating in regulated, classified, or air-gapped environments where offline tooling is a hard requirement (e.g., defense, government, critical infrastructure)
- Security training/academic environments, where students or interns want an end-to-end example of a vulnerability-management pipeline
- Small-to-mid-sized security teams that don't have the budget for expensive enterprise VAPT reporting suites

---

## How Worth Using Is This Tool

For its intended purpose — accelerating post-scan triage and reporting while keeping all data fully offline — VulnIntel is genuinely useful and fills a real gap: most affordable offline tools stop at "parse and display," while VulnIntel goes further by adding risk scoring, root-cause clustering, fix-impact simulation, and AI-generated plain-language explanations, all without needing an internet connection or a paid API key.

Its value is highest for teams that already have their own scanning process in place and are looking to save time on what typically comes *after* the scan — turning raw output into a prioritized, explainable, client-ready deliverable. It is less suited as a replacement for enterprise-grade, multi-tenant vulnerability-management platforms (like large commercial VM suites) in its current form, mainly due to the SQLite-based single-node architecture and currently limited multi-user support — both of which are listed under Future Scope below.

In short: **as an offline VAPT productivity and reporting accelerator, it is a strong, practical tool; as a full enterprise vulnerability-management platform, it is a promising foundation that would benefit from the scalability and collaboration features listed in the roadmap.**

---

## Future Scope

- Docker containerization
- Role-Based Access Control (RBAC)
- Multi-user team dashboards
- Real-time scanning support
- Private/Hybrid Cloud hosting and deployment option
- Advanced AI agent workflows
- PDF/DOCX export improvements
- SIEM integration (Splunk, ELK)
- Automated vulnerability patch suggestions
- Expanded graph-based attack path visualization
- Support for larger, more capable local AI models as a configurable, hardware-aware default

---

## File Structure

```
VulnIntel/
│
├── backend/
│   ├── static/
│   │   ├── css/
│   │   ├── js/            (Chart.js, Lucide icons — bundled locally, no CDN)
│   │   └── fonts/
│   ├── templates/
│   ├── database.py
│   ├── email_service.py
│   ├── enrichment.py
│   ├── file_validator.py
│   ├── graph_engine.py
│   ├── kev_cache.json
│   ├── main.py
│
├── parsers/
│   ├── base_parser.py
│   ├── nmap_parser.py
│   ├── zap_parser.py
│   ├── burp_parser.py
│   ├── other_parser.py
│   ├── normalizer.py
│   ├── plugin_registry.py
│   └── plugins/
│
├── services/
│   ├── normalization_engine.py
│   ├── parser_validator.py
│   ├── scan_completeness.py
│   ├── confidence_engine.py
│   ├── correlation_engine.py
│   ├── root_cause_engine.py
│   ├── remediation_engine.py
│   ├── asset_engine.py
│   └── threat_intel_service.py
│
├── tests/
├── screenshots/
├── uploads/                (sample scan files for testing)
├── requirements.txt
├── package.json
└── README.md
```

---

## Testing

```bash
python -m pytest
```

OR run an individual test file:

```bash
python tests/test_finding_deduplication.py
```

---

## License

This project is developed for **Bharat Electronics Limited (BEL)** evaluation and academic/internship use.

Unauthorized commercial use, redistribution, or reproduction is strictly prohibited without permission.

---

## Contribution

This is an internal/academic project. Contributions are currently restricted.

For improvements or suggestions, contact the project maintainer.

---

## Acknowledgements

- Flask Framework
- NVD Database
- EPSS Project
- CISA KEV Catalog
- OWASP ZAP
- Nmap
- Burp Suite
- Ollama (local AI inference)
- Chart.js
- Lucide Icons

---

## Developer & Author

### **Prachi Shankar Inamdar**

**Lead Developer • Project Architect • Author**

VulnIntel was conceived, designed, developed, tested, and documented by **Prachi Shankar Inamdar** as an independent cybersecurity project during her VAPT internship at Bharat Electronics Limited (BEL).

> **VulnIntel — Designed. Engineered. Secured.**

---
