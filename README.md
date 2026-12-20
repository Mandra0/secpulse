# SecPulse — Live Web Security & Misconfiguration Auditor

SecPulse is a passive, read-only web security auditor built with **FastAPI**, **httpx**, **SQLite**, and **ReportLab**. Paste any public URL to get a 100-point security grade (`A+` to `F`), category breakdown, copy-ready remediation snippets (**Nginx**, **FastAPI**, **Express**), scan history, and 1-click PDF export.

## Key Features
- **SSRF-Safe Scanner (`app/security.py`):** Resolves DNS before fetching and blocks all loopback, private, link-local, multicast, and reserved IPv4/IPv6 ranges (including post-redirect destinations).
- **5 Weighted Audit Domains (`app/scanner.py`):**
  - Transport & TLS (25 pts): HTTPS enforcement, TLS protocol version, certificate expiry.
  - Security Headers (35 pts): HSTS, CSP, Clickjacking (`X-Frame-Options` / `frame-ancestors`), `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`.
  - Cookie Hardening (15 pts): `Secure`, `HttpOnly`, and `SameSite` flags.
  - CORS Policy (15 pts): Detects dangerous wildcard + credentials misconfigurations.
  - Info Disclosure (10 pts): Flags exposed `Server` and `X-Powered-By` version banners.
- **Actionable Remediation Snippets:** Every warning or failure includes copy-pasteable config patches for Nginx, FastAPI, and Express.
- **SQLite History & PDF Reports:** Parameterized SQLite persistence (`app/storage.py`) and executive A4 PDF report generation (`app/pdf_report.py`).

## Quick Start (Local)
```powershell
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000 --no-server-header
```
Open `http://127.0.0.1:8000` (API Swagger docs at `http://127.0.0.1:8000/docs`).

## Run Tests
```powershell
python -m unittest discover -s tests -v
```

## Run with Docker
```powershell
docker build -t secpulse .
docker run -p 8000:8000 secpulse
```
