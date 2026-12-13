# EmailForensic
#Problem Statement 
AI-Powered Email Threat Detection, GeoLocation and Forensic Intelligence Platform

#Description
Background Email continues to be one of the most widely used communication channels in government, education, banking,and enterprise ecosystems. However, it also remains one of the most exploited attack vectors for phishing,impersonation, business email compromise, financial fraud, credential theft, and malware delivery. Threat actors increasingly use spoofed domains, deceptive sender identities, social engineering techniques, and compromised infrastructure to send highly convincing fraudulent emails that appear legitimate to end users.Traditional email security controls such as spam filters, static blacklists, and rule-based signature mechanisms are often insufficient to detect sophisticated fraudulent emails. Attackers now use AI-generated language,domain lookalikes, display-name spoofing, hidden redirection links, and relay chains to evade standard detection systems. In many cases, even when a suspicious email is identified, organizations lack the technical capability to effectively trace the source path, identify probable sender infrastructure, correlate geolocation clues, and support investigation into the origin of the email.This gap creates major challenges for cybersecurity teams, law enforcement support, fraud response units, and institutional administrators who need not only to detect malicious emails but also to investigate their source and reveal indicators that may help identify the actor or infrastructure behind the attack.
• Problem Statement Current email security ecosystems primarily focus on filtering or blocking suspicious content but provide limited intelligence for deep forensic tracing of fraudulent email origins. Existing tools often do not adequately correlate email headers, SMTP relay paths, SPF/DKIM/DMARC validation results, IP reputation, geolocation indicators, domain registration intelligence, and behavioral patterns to build a complete picture of the sender’s identity or operating location.There is a need for an AI-powered platform capable of detecting phishing, spoofed, impersonated, and fraudulent emails in real time or near real time, analyzing the complete technical structure of an email, tracing its transmission path across mail servers, estimating its origin with location, and generating forensic intelligence and investigative insights that assist in identifying malicious infrastructure, compromised systems, or threat actors behind the attack.The solution should support forensic analysis, fraud prevention, institutional email security, and investigation workflows while maintaining legal, privacy, and evidentiary standards.
• Proposed Solution Develop an AI-Powered Email Threat Detection, GeoLocation and Forensic Intelligence Platform that combines Natural Language Processing (NLP), Machine Learning (ML), email header forensics, IP intelligence, domain analysis, and graph-based correlation to identify suspicious emails,detect advanced email threats, and investigate their probable origin.

The system should ingest raw email content, metadata, and headers; validate sender authentication mechanisms;

extract indicators of compromise; reconstruct relay paths; analyze originating IP addresses and associated geolocation data; and generate a confidence-based assessment of fraud risk and probable sender origin. The platform should provide actionable alerts, visual trace maps, and forensic reports for security analysts,administrators, and investigators.

• Key Components
• Fraudulent Email Detection Engine o NLP-based analysis of email subject lines, body text, urgency cues, impersonation language, and social engineering patterns.

o Detection of phishing indicators such as spoofed sender addresses, deceptive domains, suspicious attachments, malicious links, and obfuscated URLs.

o AI/ML models to classify emails as legitimate, suspicious, impersonated, phishing, or fraud-related.

o Identification of business email compromise patterns such as payment diversion, fake invoice requests, credential harvesting attempts, and executive impersonation.

• Email Header and Protocol Analysis Module o Deep analysis of email headers including Return-Path, Received headers, Message-ID, Reply-To,DKIM signatures, SPF alignment, and DMARC status.

o Detection of anomalies in mail routing, forged sender fields, relay manipulation, and spoofed transmission records.

o Validation of whether the email was sent through authorized infrastructure or suspicious relay paths.

• Origin Traceability and Location Analysis o Extraction of originating IP addresses from header chains and identification of the earliest reliable sending node.

o IP geolocation mapping to estimate the likely country, region, city, ISP, hosting provider, or proxy service associated with the email source.

o Correlation with VPN, TOR, open relay, botnet, or cloud-hosted infrastructure indicators where applicable.

o Domain intelligence analysis using WHOIS data, DNS records, MX records, hosting fingerprints,and registrar details to identify suspicious sender infrastructure.

• Identity Correlation and Attribution Support o Correlation of email indicators with known threat intelligence, blacklists, previous incidents,domain clusters, and repeated fraud campaigns.

o Graph-based relationship analysis between sender domains, IP addresses, aliases, reply chains, and linked infrastructure.

o Confidence-based investigative assessment to assist in revealing probable sender identity, associated infrastructure, or campaign-level attribution patterns.

o Support for flagging whether the email likely originated from a compromised account, spoofed domain, anonymized infrastructure, or direct malicious actor environment.

• Alerting, Dashboard, and Forensic Reporting o Real-time alerts for high-risk emails before user interaction or administrative approval.

o Analyst dashboard showing fraud score, spoofing indicators, sender trace path, geolocation map,and attribution confidence.

o Generation of structured forensic reports for institutional action, legal review, cyber incident response, and support to law enforcement agencies.

o Searchable case management view for grouping related fraudulent emails into campaigns.

• Privacy, Legal, and Compliance Safeguards o Controlled handling of personal data and metadata in accordance with organizational privacy policies.

o Logging, evidence preservation, and chain-of-custody support for investigation purposes.

oConfigurable retention and masking mechanisms for sensitive communication data.

• Expected Outcomes
• Early and accurate detection of fraudulent, spoofed, and phishing-based email attacks.
• Improved ability to trace suspicious email origin paths and identify probable source infrastructure.
• Enhanced fraud investigation capability through geolocation analysis, domain intelligence, and sender attribution support.
• Reduced financial loss, reputational damage, and unauthorized disclosure of confidential information caused by email-based fraud.
• Better institutional readiness for cyber incident response, forensic investigation, and enforcement coordination.



---

## Running EmailForensic (Quick Start)

> Added during the Phase 1 audit/repair cycle. The sections above are the original problem statement.

### Prerequisites

- Python 3.11+ (project venv created with 3.12)
- Node.js 20.19+ / npm
- MySQL 8.x running locally (default `127.0.0.1:3306`)
- A Groq API key (for AI analysis; without it, endpoints return an honest `503 AI not configured`)

### 1. Backend

```powershell
cd Backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env   # then fill in GROQ_API_KEY and MySQL credentials
uvicorn main:app --host 127.0.0.1 --port 8000
```

The database schema is created automatically at application startup — no manual
initialization step is required.

The API is available at `http://127.0.0.1:8000` (see `http://127.0.0.1:8000/api/health`).

### 2. Frontend

```powershell
cd Frontend
npm install
npm run dev          # serves on http://localhost:5173
```

The dev server proxies nothing by default; the frontend calls the backend directly at
`http://127.0.0.1:8000` (override at build time with `VITE_API_BASE_URL`).
CORS allows origins on ports 5173/5174 by default (override with the `CORS_ORIGINS`
comma-separated environment variable on the backend).

### 3. Tests

```powershell
# Backend unit/fixture tests (offline, no API usage)
cd Backend
python test_phase1.py

# Backend API integration tests (offline, in-process TestClient)
python test_api_integration.py

# Frontend
cd Frontend
npm test          # Vitest unit tests (4 files, 29 tests)
npm run lint
npm run build
```

### API endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | Liveness + AI/database capability flags |
| POST | `/api/analyze-email` | Analyze an uploaded `.eml` (max 10 MB) |
| POST | `/api/analyze-text` | Analyze pasted subject/body text |
| POST | `/api/analyze-social-engineering` | Standalone social-engineering analysis |
| GET | `/api/analysis-history` | Paginated analysis history |
| GET | `/api/analysis-history/{analysis_id}` | Single sanitized analysis snapshot |
| GET | `/api/stats/summary` | Aggregate counters for dashboard/reports |
| GET | `/api/indicators` | Stored indicators of compromise |
| GET | `/api/reports/export.csv` | CSV report export with filters |
| GET | `/api/ip-intelligence/{ip}` | Geo/ASN/proxy intel (ipapi.co) |
| GET | `/api/domain-intelligence/{domain}` | DNS + RDAP intel |

### Security notes

- The backend has **no authentication** and is intended as a **localhost-only** tool.
  Do not bind it to a public interface or expose it beyond loopback without adding auth.
- Keep `.env` out of version control (it is gitignored); never commit API keys.
- Email bodies are stripped from stored history snapshots before persistence.
