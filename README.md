# 🔒 SSL Sentinel

> Live SSL/TLS Certificate Analysis Platform by Karanam Shrivasta

SSL Sentinel is a cybersecurity project that performs real-time SSL/TLS certificate analysis directly from target servers. It provides certificate validation, TLS inspection, security grading, expiration monitoring, certificate fingerprinting, bulk scanning, watchlist monitoring, exportable reports, REST APIs, and a modern Flask dashboard. All certificate data is fetched live without external APIs. :contentReference[oaicite:0]{index=0}

---

## ✨ Features

- 🔍 Live SSL/TLS Certificate Analysis
- 🛡️ Certificate Validation & Trust Checks
- 📅 Expiration Monitoring
- 🔐 TLS Version Detection
- ⚙️ Cipher Suite Analysis
- 🏆 Security Scoring & Letter Grades
- 🧾 Certificate Fingerprinting (SHA256, SHA1, MD5)
- 🌐 Subject Alternative Name (SAN) Analysis
- 📜 Certificate Chain & Issuer Information
- 📊 Historical Scan Tracking (SQLite)
- 📁 Export Reports (JSON, CSV, TXT)
- 🚀 Bulk Host Scanning
- 👀 Watchlist Monitoring
- 🔄 Certificate Comparison Tool
- 🔗 REST API Endpoints
- 🎨 Modern Flask Web Dashboard

---

## 📸 Dashboard Modules

### Certificate Checker
Analyze any SSL/TLS-enabled host and receive a complete security report.

### History
Store and review previous scans using SQLite.

### Bulk Scanner
Scan multiple domains simultaneously using threaded workers.

### Watchlist
Track important certificates and monitor expiration dates.

### Compare
Compare two certificate scans side-by-side.

### API
Retrieve scan results programmatically via REST endpoints.

---

## 🏗️ Tech Stack

```text
Python
Flask
SQLite
Cryptography
OpenSSL
HTML
CSS
JavaScript
```

---

## 🚀 Installation

### Clone Repository

```bash
git clone https://github.com/mrshrivasta/ssl-sentinel.git
cd ssl-sentinel
```

### Install Dependencies

```bash
pip install flask cryptography
```

### Run Web Dashboard

```bash
python ssl_checker.py
```

Open:

```text
http://127.0.0.1:5000
```

### Run On Custom Port

```bash
python ssl_checker.py --port 8080
```

---

## 💻 CLI Usage

Scan a single domain:

```bash
python ssl_checker.py --cli google.com
```

Example:

```bash
python ssl_checker.py --cli github.com
```

---

## 🌐 REST API

### Check Certificate

```http
GET /api/check?host=google.com
```

Example Response:

```json
{
  "hostname": "google.com",
  "tls_version": "TLSv1.3",
  "grade": "A+",
  "score": 100
}
```

### View Scan History

```http
GET /api/history
```

---

## 📊 Security Checks Performed

SSL Sentinel evaluates:

- Certificate Expiration
- TLS Version Security
- Cipher Strength
- Public Key Strength
- Signature Hash Security
- Hostname Validation
- SAN Verification
- Certificate Transparency
- OCSP Information
- CRL Distribution Points
- Must-Staple Support
- Self-Signed Detection
- Certificate Authority Detection

---

## 📁 Report Export Formats

Generate reports in:

```text
JSON
CSV
TXT
```

Perfect for:

- Security Audits
- Compliance Reports
- Internal Documentation
- Certificate Inventories

---

## 🔒 Security Grading System

```text
A+ : 90 - 100
A  : 80 - 89
B  : 70 - 79
C  : 55 - 69
D  : 40 - 54
F  : 0  - 39
```

---

## 🎯 Use Cases

- SSL/TLS Security Audits
- Certificate Expiration Tracking
- Infrastructure Monitoring
- DevOps Security Reviews
- Compliance Validation
- Cybersecurity Learning
- Blue Team Operations
- Security Research

---

## 📈 Project Highlights

✅ Real SSL/TLS Data

✅ No Mocked Responses

✅ No Third-Party APIs

✅ No API Keys Required

✅ Multi-threaded Bulk Scanning

✅ Local SQLite Storage

✅ Exportable Reports

✅ REST API Support

✅ Modern Responsive Dashboard

---

## 👨‍💻 Author

**Karanam Shrivasta**

GitHub:
https://github.com/mrshrivasta

LinkedIn:
https://linkedin.com/in/karanam-shrivasta

---

## ⚠️ Disclaimer

SSL Sentinel is intended for educational, research, monitoring, and defensive cybersecurity purposes only. Always ensure you have authorization before assessing systems you do not own or manage.

---

## ⭐ Support

If you find this project useful:

⭐ Star the repository

🍴 Fork the project

🛠️ Contribute improvements

📢 Share it with the cybersecurity community



# ⚠️ IMPORTANT DISCLAIMER

## READ BEFORE USING THIS SOFTWARE

SSL Sentinel is an educational and research-oriented cybersecurity project created by **Karanam Shrivasta**.

This project is provided strictly for:

- Educational Purposes
- Learning Purposes
- Research Purposes
- Demonstration Purposes
- Security Awareness
- Portfolio Purposes

This project is NOT:

- A Commercial Security Product
- A Certificate Authority
- A Compliance Certification Tool
- An Enterprise Security Platform
- A Managed Security Service
- A Replacement For Professional Security Audits

---

# ⚠️ LIVE DATA NOTICE

SSL Sentinel collects and analyzes SSL/TLS certificate information directly from target hosts.

All certificate information, TLS versions, cipher suites, expiration dates, issuer information, and security findings are derived from live network connections.

Network conditions, certificate changes, server configurations, DNS issues, and service availability may affect scan results.

Results may change over time.

Users should independently verify all findings.

---

# ⚠️ NO WARRANTY

THIS SOFTWARE IS PROVIDED "AS IS".

NO WARRANTIES OF ANY KIND ARE PROVIDED.

The author makes NO guarantee regarding:

- Accuracy
- Reliability
- Availability
- Security Ratings
- Security Scores
- Certificate Grades
- Scan Results
- Certificate Validation Results
- Network Availability
- Service Continuity

The software may contain:

- Bugs
- Errors
- Incomplete Analysis
- Incorrect Classifications
- False Positives
- False Negatives

---

# ⚠️ USER RESPONSIBILITY

By downloading, installing, modifying, distributing, executing, or using this software, you acknowledge and agree that:

- You are solely responsible for your actions.
- You are solely responsible for how you use this software.
- You are solely responsible for verifying scan results.
- You are solely responsible for complying with all applicable laws and regulations.
- You are solely responsible for ensuring that you have authorization to assess systems you do not own.

Use this software entirely at your own risk.

---

# ⚠️ LIABILITY DISCLAIMER

To the maximum extent permitted by applicable law:

**Karanam Shrivasta shall not be held responsible or liable for:**

- Data Loss
- Network Disruptions
- Incorrect Findings
- False Positives
- False Negatives
- Misclassification of Certificates
- Security Incidents
- Compliance Issues
- Business Losses
- Financial Losses
- Legal Consequences
- Direct Damages
- Indirect Damages
- Consequential Damages
- Special Damages

Once this software has been downloaded, installed, modified, distributed, or used, all responsibility remains solely with the user.

---

# ⚠️ AUTHORIZATION NOTICE

Users must only scan, analyze, monitor, or assess systems, domains, servers, certificates, and infrastructure that they own or are explicitly authorized to test.

Unauthorized testing may violate laws, regulations, service agreements, or organizational policies.

The author does not authorize or endorse unlawful activity.

---

# 📜 License

Educational and Research Use Only.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.

USE AT YOUR OWN RISK.

© Karanam Shrivasta. All Rights Reserved.
