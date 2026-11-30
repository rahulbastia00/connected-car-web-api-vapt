# Connected-Car Web, REST API & Cloud Storage VAPT Engagement (crAPI)

**Engagement Type:** Grey-Box Web Application, REST API & Cloud Storage Penetration Test  
**Standards Alignment:** OWASP Top 10 (2021) · OWASP API Security Top 10 (2023) · NIST SP 800-115 · MITRE CWE  
**Deliverables:** [Full VAPT Assessment Report (Markdown)](report/VAPT-Assessment-Report.md) · [Executive PDF Report](report/VAPT-Assessment-Report.pdf) · [Evidence Archive](evidence/)

---

## Executive Overview

This repository contains the complete Vulnerability Assessment and Penetration Testing (VAPT) deliverables for a containerized **Connected-Car Web & REST API Platform (crAPI)** and its supporting **S3-compatible cloud object storage** tier. The engagement combined network service discovery, response-calibrated endpoint enumeration, automated DAST scanning with manual false-positive triage, authenticated API exploitation, and cloud storage access-control auditing.

---

## Architecture & Scope Audited

| Layer / Component | Endpoint / Binding | Technology / Protocol | Security Focus |
| :--- | :--- | :--- | :--- |
| **Web & API Gateway** (`crapi-web`) | `http://localhost:8888` | OpenResty `1.27.1.2` + React SPA | Reverse proxy routing, HTTP security headers, server banners, SPA fallback triage |
| **Identity Microservice** (`crapi-identity`) | `/identity/*` (Internal `8080/tcp`) | REST API + RS256 JWT | Vehicle BOLA/IDOR, admin BFLA, JWT lifetime & revocation |
| **Workshop Microservice** (`crapi-workshop`) | `/workshop/*` (Internal `8000/tcp`) | REST API | Mass assignment / order state manipulation, mechanic SSRF, CORS policy |
| **Community Microservice** (`crapi-community`) | `/community/*` (Internal `8087/tcp`) | REST API | Excessive data exposure (PII & `vehicleid` leakage) |
| **S3-Compatible Object Storage** | `http://localhost:9000/crapi-vehicle-docs/` | `Server: Silo` (S3 REST XML API) | Anonymous bucket listing (`ListObjectsV2`) & unauthenticated file retrieval |
| **Mail Inspection Service** (`mailhog`) | `http://localhost:8025` | Golang `net/http` | Internal SSRF pivot target & OTP/onboarding credential exposure |

---

## Toolchain & Methodology

- **Port & Service Fingerprinting:** `nmap` (`7.98`)
- **Endpoint Fuzzing & Calibration:** `ffuf` (`v2.1.0-dev`) with response-size filtering (`-fs 49`) and curated API wordlists ([wordlists/api-words.txt](wordlists/api-words.txt))
- **Automated DAST & Manual Triage:** OWASP ZAP (`v2.17.0`, archived in [evidence/zap-scan-report.html](evidence/zap-scan-report.html)) with manual elimination of SPA fallback `.env` and JS bundle false positives
- **Manual API & Cloud Exploitation:** Burp Suite Repeater and `curl` (authenticated RS256 JWT testing, S3 `ListObjectsV2`/`GetObject` validation)

---

## Findings & Severity Summary

| Severity | Count | Confirmed Finding IDs | Key Highlight |
| :--- | :---: | :--- | :--- |
| **Critical** | **1** | `CRAPI-004` | Full-read SSRF in `POST /workshop/api/merchant/contact_mechanic` exposing internal MailHog emails, VINs, and pincodes |
| **High** | **4** | `CRAPI-002`, `CRAPI-003`, `CRAPI-005`, `CRAPI-008` | Vehicle GPS BOLA/IDOR, Shop Order Mass Assignment (`$10` balance refund bypass), Admin Video Deletion BFLA, and Unauthenticated S3 Bucket Listing & File Exposure |
| **Medium** | **2** | `CRAPI-001`, `CRAPI-006` | Excessive PII/`vehicleid` exposure in Community Posts API; Missing CSP, `X-Frame-Options`, and `X-Content-Type-Options` gateway headers |
| **Low** | **1** | `CRAPI-007` | Web server version banner disclosure (`Server: openresty/1.27.1.2`) |
| **Informational** | **2** | `INFO-001`, `INFO-002` | 7-day unrevokable RS256 JWT lifetime; permissive wildcard CORS (`*`) on `/workshop/api/*` |

---

## Repository Structure

```text
crapi-vapt-project/
├── README.md                          # Engagement overview and navigation
├── docker-compose.yml                 # Target containerized crAPI stack definition
├── wordlists/                         # Curated API enumeration wordlists
├── report/
│   ├── VAPT-Assessment-Report.md      # Full technical VAPT report (Markdown)
│   └── VAPT-Assessment-Report.pdf     # Client-ready PDF export of the report
└── evidence/
    ├── zap-scan-report.html           # Raw OWASP ZAP v2.17.0 DAST HTML output
    ├── 01-reconnaissance/             # Nmap & ffuf baseline/calibration screenshots
    └── 02-findings/                   # Reproducible PoC screenshots (CRAPI-001 to CRAPI-008)
```

---

## Quick Links

- **Technical Report (Markdown):** [report/VAPT-Assessment-Report.md](report/VAPT-Assessment-Report.md)
- **Technical Report (PDF):** [report/VAPT-Assessment-Report.pdf](report/VAPT-Assessment-Report.pdf)
- **Reconnaissance Evidence:** [evidence/01-reconnaissance/](evidence/01-reconnaissance/)
- **Exploitation & DAST Evidence:** [evidence/02-findings/](evidence/02-findings/)
- **Raw DAST Scan Output:** [evidence/zap-scan-report.html](evidence/zap-scan-report.html)
