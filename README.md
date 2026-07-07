# VulnIntel – AI-Powered Vulnerability Intelligence & Reporting Platform

![Python](https://img.shields.io/badge/Python-3.12-blue)
![Flask](https://img.shields.io/badge/Framework-Flask-black)
![AI Model](https://img.shields.io/badge/AI-Local%20LLaMA%20Inference-orange)
![Security](https://img.shields.io/badge/Security-Vulnerability%20Intelligence-red)

VulnIntel is a secure, Flask-based vulnerability intelligence platform designed for automated parsing, enrichment, and reporting of security scan results. It is built as an end-to-end system for analyzing vulnerability data from multiple scanners, enriching it with threat intelligence, and generating structured reports with AI-assisted insights.

The system is designed for **local deployment with LLaMA-based AI integration**, making it suitable for secure environments where sensitive scan data should not leave the system.

---

# Project Highlights

- Multi-scanner vulnerability ingestion
- Automated parsing & normalization
- Threat intelligence enrichment (CVE, CVSS, EPSS, KEV)
- Local AI analysis using LLaMA (offline/secure inference)
- Interactive dashboards and alerts
- Professional report generation
- Secure authentication system
- Attack Path Graph Feature to map and diagnose supply-chain attack scenarios

---

# System Requirements

## Minimum Requirements

- Python 3.10+
- 4 GB RAM (8 GB recommended for AI features)
- 2 CPU cores minimum
- Windows / Linux / macOS
- SQLite (default database)

## Recommended Setup

- 8–16 GB RAM (for local LLaMA inference)
- GPU optional (for faster AI inference)
- SSD storage

---

# Features

## Core Features

- Scan report upload and processing
- Vulnerability parsing engine
- Unified normalized data model
- Risk scoring and severity classification
- Scan history tracking

## AI Features (Local LLaMA)

- Local LLaMA-based vulnerability explanations
- Attack impact analysis
- Remediation suggestions
- Executive summaries
- No external AI API dependency for core analysis

## Intelligence Enrichment

- CVE lookup (NVD)
- CVSS scoring
- EPSS probability scoring
- CISA KEV database mapping

## Reporting

- HTML report generation
- Professional security report templates
- Export-ready vulnerability summaries

---

# Supported File Formats

| Scanner Tool | Format | Type |
|-------------|--------|------|
| Nmap        | XML/JSON    | Network scan |
| OWASP ZAP   | XML/JSON    | Web vulnerability scan |
| Burp Suite  | XML/JSON    | Web application scan |
| Nikto/OpenVAS/SQLMap/Other | XML/JSON    | Generic vulnerability data |

---

# System Architecture

```text
User
  ↓
Flask Web App
  ↓
Authentication Layer (Secure Session Handling)
  ↓
File Upload + Validation
  ↓
Scanner Parsers (Nmap / ZAP / Burp / Others)
  ↓
Normalization Engine
  ↓
Threat Intelligence Enrichment
  ↓
SQLite Database
  ↓
AI Layer (Local LLaMA Inference)
  ↓
Dashboard + Reports + Alerts

# Security Features

- Password hashing using secure hashing algorithms  
- Session-based authentication  
- Secure file upload validation (type + structure checks)  
- Prevention of arbitrary file execution  
- Environment variable-based secret management  
- `.env` excluded from version control  
- Input sanitization in upload pipeline  
- Local AI processing (no external data leakage for sensitive scans)  

---

# API Integration

## 1. NVD (National Vulnerability Database)
Used for CVE descriptions and metadata.

## 2. EPSS (Exploit Prediction Scoring System)
Used to estimate exploitation probability.

## 3. CISA KEV Catalog
Identifies actively exploited vulnerabilities.

## 4. AI API / Local LLaMA
Used for:
- Vulnerability explanation  
- Risk interpretation  
- Remediation suggestions  

Runs locally (no cloud dependency for core AI logic).

---

# Installation

```bash
git clone https://github.com/<your-username>/VulnIntel.git
cd VulnIntel
```

---

# Create Virtual Environment

## Windows

```bash
python -m venv venv
venv\Scripts\activate
```

## Linux / macOS

```bash
source venv/bin/activate
```

---

# Install Dependencies

```bash
pip install -r requirements.txt
```

---

# Environment Setup

Create:

```
backend/.env
```

## Example `.env`

```env
FLASK_SECRET_KEY=your_secret_key
EMAIL_ADDRESS=your_email
EMAIL_PASSWORD=your_password

NVD_API_KEY=your_key
AI_MODEL_PATH=path_to_local_llama_model
```

---

# Running the Project

```bash
cd backend
python main.py
```

---

## Access Application

```
http://127.0.0.1:5000
```

---

# Application Pages

## Landing Page (Index)
Entry point of the application with navigation to login and signup.

![Index](screenshots/Home.png)

---

## About Page
About VulnIntel - Information Page.

![About](screenshots/About1.png)
![About](screenshots/About2.png)
![About](screenshots/About3.png)

---

## Signup Page
User registration interface.
Implemented password strength checker for security.

![Signup](screenshots/SignUp1.png)
![Signup](screenshots/SignUp2.png)

---

## Login Page
Secure user authentication portal.

![Login](screenshots/Login.png)

---

## Dashboard
Displays:
- Total vulnerabilities  
- Severity breakdown  
- Risk metrics  
- Recent scan logs
- Overall findings

![Dashboard](screenshots/Dashboard1.png)
![Dashboard](screenshots/Dashboard2.png)
![Dashboard](screenshots/Dashboard3.png)
![Dashboard](screenshots/Dashboard4.png)
![Dashboard](screenshots/Dashboard5.png)
![Dashboard](screenshots/Dashboard6.png)

---

## Upload Page
Upload scan reports (only .xml, .json formats supported) from external cybersecurity testing tools for processing.

- NMAP SCAN
- OWASP ZAP SCAN
- BURP SUITE SCAN
- OTHERS - OPENVAS, NIKTO, SQLMAP SCAN

![Upload](screenshots/Upload1.png)
![Upload](screenshots/Upload2.png)

---

## AI Analysis Page
Local LLaMA-powered vulnerability interpretation and remediation guidance.

![Analyze](screenshots/Analyze1.png)
![Analyze](screenshots/Analyze2.png)
![Analyze](screenshots/Analyze3.png)
![Analyze](screenshots/Analyze4.png)
![Analyze](screenshots/Analyze5.png)
![Analyze](screenshots/Analyze6.png)
![Analyze](screenshots/Analyze7.png)
![Analyze](screenshots/Analyze8.png)

---

## Alerts Page
Displays critical/high-risk vulnerability alerts.

![Alerts](screenshots/Alerts1.png)
![Alerts](screenshots/Alerts2.png)
![Alerts](screenshots/Alerts3.png)
![Alerts](screenshots/Alerts4.png)
![Alerts](screenshots/Alerts5.png)

---


## Reports Page
Generated professional security reports with structured findings.

- Formats Supported: HTML, PDF
- Preview of reports available on same page and later as download.

![Reports](screenshots/Reports1.png)
![Reports](screenshots/Reports2.png)
![Reports](screenshots/Reports3.png)
![Reports](screenshots/Reports4.png)
![Reports](screenshots/Reports5.png)
![Reports](screenshots/Reports6.png)
![Reports](screenshots/Reports7.png)

---

## History Page
Tracks all previously uploaded scans and reports.

![History](screenshots/History1.png)
![History](screenshots/History2.png)
![History](screenshots/History3.png)

---

## Settings Page
User configuration:
- Password change  
- Email update  
- Notification preferences  
- Account deletion (secured with verification)  

![Settings](screenshots/Settings1.png)
![Settings](screenshots/Settings2.png)
![Settings](screenshots/Settings3.png)

---

# Known Limitations

- Local LLaMA performance depends on system RAM/CPU  
- Large scan files may slow processing  
- No real-time scanning (batch upload only)  
- Limited multi-user collaboration support  
- SQLite not suitable for large-scale production deployments  

---

# Future Scope

- Docker containerization  
- Role-Based Access Control (RBAC)  
- Multi-user team dashboards  
- Real-time scanning support  
- Private/Hybrid Cloud hosting and deployment option  
- Advanced AI agent workflows  
- PDF/DOCX export improvements  
- SIEM integration (Splunk, ELK)  
- Automated vulnerability patch suggestions  
- Graph-based attack path visualization  

---

# File Structure

```
VulnIntel/
│
├── backend/
│   ├── static/
│   ├── templates/
│   ├── database.py
│   ├── email_service.py
│   ├── enrichment.py
│   ├── file_validator.py
│   ├── kev_cache.json
│   ├── main.py
│
├── parsers/
│   ├── nmap_parser.py
│   ├── zap_parser.py
│   ├── burp_parser.py
│   ├── other_parser.py
│   ├── normalizer.py
│
├── tests/
├── screenshots/
├── requirements.txt
├── README.md
```

---

# Testing

```bash
python -m pytest
```

OR

```bash
python tests/test_finding_deduplication.py
```

---

# License

This project is developed for **Bharat Electronics Limited (BEL)** evaluation and academic/internship use.

Unauthorized commercial use, redistribution, or reproduction is strictly prohibited without permission.

---

# Contribution

This is an internal/academic project. Contributions are currently restricted.

For improvements or suggestions, contact the project maintainer.

---

# Acknowledgements

- Flask Framework  
- NVD Database  
- EPSS Project  
- CISA KEV Catalog  
- OWASP ZAP  
- Nmap  
- Burp Suite  
- Local LLaMA ecosystem  
```
```
