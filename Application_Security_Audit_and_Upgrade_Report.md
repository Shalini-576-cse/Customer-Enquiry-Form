# Application Security Audit and Upgrade Report

**Application:** Interior Design Studio — Enquiry Management Web Application  
**Stack:** HTML, CSS, JavaScript, Python 3.14 (Flask 3.1.3), MySQL 26.10.0  
**Local Development URL:** `http://127.0.0.1:5001/` (HTTP — local development only)  
**Audit & Upgrade Date:** 2026-12-30

> **Honesty Notice:** Local development currently runs over HTTP on `127.0.0.1:5001`. Production HTTPS, HSTS, TLS certificate termination, off-site encrypted backup storage, and automated backup scheduling require production hosting infrastructure and are **not** falsely claimed to be active locally.

---

## 1. Executive Summary & Feature Status Matrix

Every requested security, authentication, database, backup, and UI requirement is classified using the required status labels:

| # | Security / Functional Area | Status | Evidence & Notes |
|---|---|---|---|
| 1 | Customer Enquiry Form UI Redesign & Optimized Photography | **Implemented and tested** | Redesigned `/` with full-bleed hero image (`hero-living-room`), 3 curated room spaces (`space-kitchen`, `space-bedroom`, `space-dining`), warm ivory/beige/taupe/brown/charcoal palette, responsive WebP + JPEG `<picture>` elements (`fetchpriority="high"` on hero, `loading="lazy"` below fold). Branding fully removed. |
| 2 | Complete Branding Removal ("Atelier Mercer" / "AM") | **Implemented and tested** | Removed from templates, CSS, Python, tests, and README. Verified by automated test (`test_branding_removed_from_public_and_auth_pages`) and case-insensitive repo grep. |
| 3 | Owner Authentication & Authorization (`/login`, `/dashboard`, `/api/*`) | **Implemented and tested** | Dedicated `/login` with no public registration. All dashboard pages and management APIs enforce server-side authentication (`302` redirect for HTML, `401` JSON for APIs). Tested both in unit suite and against live MySQL. |
| 4 | Password Security (Argon2id + Strong Policy + Change Password) | **Implemented and tested** | `argon2-cffi` (`time_cost=3, memory_cost=65536, parallelism=2`), dummy hash verification for unknown usernames, 12-char complexity policy, `/account/password` route invalidates older sessions via `password_changed_at`. |
| 5 | Session Security (HttpOnly, SameSite, Secure in prod, Regeneration, Timeout, Logout) | **Implemented and tested** | `HttpOnly`, `SameSite=Lax`, `Secure` + `__Host-session` cookie in production (`APP_ENV=production`), absolute (8h) and idle (30m) expiration, session regeneration on login/password change, `Cache-Control: no-store`, CSRF-protected `POST /logout`. |
| 6 | Login Attack & Brute-Force Protection | **Implemented and tested** | Persistent MySQL `rate_limits` tracking per IP & username, progressive backoff delays, 5-attempt account lockout (15m), generic `"Invalid username or password."` error, redacted audit logging in `auth_events` and `logs/security.log`. |
| 7 | Customer Enquiry Spam & Bot Protection | **Implemented and tested** | Hidden honeypot (`website`), signed timing token (`URLSafeTimedSerializer`, min 2s), link/repetition content heuristics, 10-min duplicate detection, per-IP sliding-window limits (5/15m, 20/hr). Verified live against MySQL. |
| 8 | SQL Injection Prevention (Prepared Statements) | **Implemented and tested** | Every query in `config/database.py` uses `cursor(prepared=True)` with `%s` placeholders and escaped `LIKE` wildcards (`ESCAPE '\\'`). Verified with `' OR 1=1; --` against live MySQL. |
| 9 | XSS Protection (Stored & Reflected) | **Implemented and tested** | Jinja2 autoescaping enabled with zero `| safe` filters; `static/js/dashboard.js` uses `document.createElement` and `textContent` exclusively (zero `innerHTML`). Verified with `<script>` and `<img>` payloads. |
| 10 | CSRF Protection | **Implemented and tested** | Session-bound cryptographic tokens checked in constant time (`hmac.compare_digest`) via hidden inputs and `X-CSRF-Token` header on `POST`, `PATCH`, `DELETE`, and `/logout`. |
| 11 | Database Least-Privilege & Network Restriction | **Implemented and tested** | App now runs as `studio_app@127.0.0.1` (`SELECT, INSERT, UPDATE, DELETE` only on `interior_studio_enquiries.*`). Verified `DROP TABLE` and `CREATE TABLE` are denied. MySQL bound to `127.0.0.1` in `/opt/homebrew/etc/my.cnf` (was previously `*`). |
| 12 | Secret & API Key Management | **Implemented and tested** | All secrets stored in `.env` (`chmod 600`, git-ignored). `.env.example` contains placeholders only. Production fails closed if `SECRET_KEY` is missing/weak. Zero secrets in HTML/CSS/JS or logs. |
| 13 | Encrypted Database Backup & Restore | **Implemented and tested** | `scripts/backup_db.py` creates Fernet-encrypted backups (`0600`) with SHA-256 checksums in `~/Backups/interior-studio-enquiries` (separate from DB/app) using temp `0600` option file and 30-day retention pruning. Full decrypt + restore into temp DB verified (including recovery of pre-existing enquiry #3). |
| 14 | Automated Scheduled Backups & Off-Site Storage | **Requires production infrastructure** | Example cron and S3/rclone encrypted sync templates provided in `scripts/schedule_backup.example`. Scheduling and off-site cloud buckets are **not** yet configured on this machine. |
| 15 | Production HTTPS, HSTS & TLS DB Connections | **Implemented and tested (code) / Requires production infrastructure (live TLS)** | `APP_ENV=production` enforces HTTP→HTTPS `301` redirect, `Secure` cookies, `upgrade-insecure-requests`, HSTS header, and `ProxyFix`. Tested via Flask test client; live TLS certificates, reverse proxy, and remote MySQL TLS CA require production deployment. |
| 16 | Security Headers & Application Hardening | **Implemented and tested** | CSP (`script-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `COOP`, `CORP`, `no-store` on auth/API/dashboard, safe error pages, debug disabled in production, `MAX_CONTENT_LENGTH=64KB`. |
| 17 | Dependency Vulnerability Audit | **Implemented and tested** | `pip-audit -r requirements.txt` returned **`No known vulnerabilities found`**. |
| 18 | MySQL Root Account Password Hardening | **Not implemented** | Homebrew initialized `root@localhost` with an empty password (used only for admin/backup scripts locally). Recommend running `mysql_secure_installation` and setting `BACKUP_DB_PASSWORD` in `.env`. |
| 19 | Physical Device Responsive QA | **Partially implemented** | Responsive CSS Grid, fluid typography, 48px+/52px touch targets, and `@container` stacked table cards implemented for mobile/tablet/desktop; not yet manually tested on physical phones/tablets. |

---

## 2. Vulnerabilities Discovered & Fixed

1. **Publicly Accessible Owner Dashboard & APIs (Critical)**
   - *Before:* `/dashboard`, `GET /api/enquiries`, `PATCH /api/enquiries/<id>/status`, and `DELETE /api/enquiries/<id>` had zero authentication — anyone knowing the URL could view, modify, or delete all customer records.
   - *Fixed:* Implemented full server-side owner authentication (`/login`, Argon2id, `/logout`, `/account/password`) with `@login_required` and `@api_login_required` guards on every management route and API endpoint.
2. **MySQL Listening on All Interfaces (`bind_address = *`) (High)**
   - *Before:* Homebrew MySQL 26.10.0 started without `/opt/homebrew/etc/my.cnf` and listened on `TCP *:3306`.
   - *Fixed:* Created `/opt/homebrew/etc/my.cnf` with `bind-address = 127.0.0.1` and `mysqlx-bind-address = 127.0.0.1`, restarted MySQL, and verified `lsof -iTCP:3306` listens strictly on `localhost`.
3. **Application Running as MySQL `root` User (High)**
   - *Before:* `.env` configured `DB_USER=root`.
   - *Fixed:* Created least-privilege `studio_app@127.0.0.1` and `studio_app@localhost` granting only `SELECT, INSERT, UPDATE, DELETE` on `interior_studio_enquiries.*`. Verified `DROP TABLE` and `CREATE TABLE` fail with `Access denied`.
4. **No Login Brute-Force / Enquiry Spam Protection (Medium)**
   - *Before:* No rate limiting, no honeypot, no timing token, no content spam filtering, no duplicate enquiry protection.
   - *Fixed:* Added MySQL-backed `rate_limits`, progressive delays, account lockouts, signed timing token, honeypot field, link/repetition heuristics, and 10-minute duplicate detection.
5. **No Audit Logging of Security Events (Medium)**
   - *Before:* Failed logins, lockouts, unauthorized attempts, and spam blocks were unrecorded.
   - *Fixed:* Added `auth_events` table and redacted `logs/security.log` (never records passwords or tokens).
6. **Weak Production Separation & Missing Hardening Headers (Medium)**
   - *Before:* No `APP_ENV` separation for HTTPS redirects, `Secure` cookies, HSTS, `Permissions-Policy`, `COOP`, `CORP`, or `Cache-Control: no-store`.
   - *Fixed:* Implemented `config/settings.py` with fail-closed production secret enforcement, `ProxyFix` support, HTTPS enforcement, HSTS (production HTTPS only), and complete security header coverage.
7. **Unencrypted / Absent Backup Strategy (Medium)**
   - *Before:* No backup or restoration scripts existed.
   - *Fixed:* Built `scripts/backup_db.py` and `scripts/restore_db.py` with Fernet encryption, SHA-256 verification, temp `0600` option file, restrictive permissions (`0700`/`0600`), and retention pruning.
8. **Previous Branding References (Low / Requirement)**
   - *Before:* `"Atelier Mercer"` and `"AM"` appeared in header, titles, comments, and README.
   - *Fixed:* Completely removed and verified clean with grep and automated tests.

---

## 3. Remaining Security Limitations

- **Local HTTP Only:** Local development (`127.0.0.1:5001`) uses plain HTTP. HTTPS certificates, HSTS, and TLS-protected MySQL require production hosting.
- **No Multi-Factor Authentication (MFA):** Owner login currently uses single-factor credentials (username + Argon2id password + lockout/rate limiting). Adding TOTP/WebAuthn MFA is recommended before internet-facing production launch.
- **Single-Account Model & No Email Password Reset:** Password resets currently require authenticated access (`/account/password`) or CLI access (`manage.py reset-owner-password`).
- **Backup Key Storage:** `BACKUP_ENCRYPTION_KEY` currently resides in `.env` on the same machine as the app; in production, store a recovery copy in an external password manager / KMS separate from backups.
- **MySQL Local `root` Empty Password:** Homebrew MySQL defaults `root@localhost` to an empty password. Secure it with `mysql_secure_installation` for shared or production hosts.
- **Uninstalled Backup Schedule:** Cron / launchd scheduling and off-site encrypted cloud replication are provided as templates (`scripts/schedule_backup.example`) and are not yet enabled.
- **No Automated Browser/Device E2E Screenshots:** Security, API, HTML escaping, and HTTP tests were executed via Python unittest + live MySQL verification; physical mobile/tablet/desktop visual QA is still recommended.

---

## 4. Security Testing Report

### A. Automated Unit & Security Test Suite (`.venv/bin/python -m unittest discover -s tests -v`)
Result: **8/8 tests passed (1.3s)**
- `test_branding_removed_from_public_and_auth_pages` — PASS
- `test_validators_reject_bad_inputs` — PASS (name, phone, email, service, message, strong password policy)
- `test_unauthenticated_dashboard_and_apis_blocked` — PASS (`302` redirect on HTML routes, `401` on API routes)
- `test_login_generic_errors_lockout_and_logout` — PASS (identical generic errors, open redirect blocked, `no-store` header, session invalidated on logout)
- `test_login_brute_force_rate_limit_and_lockout` — PASS (`429` + `Retry-After` after 5 failed attempts)
- `test_password_change_invalidates_old_password_and_rotates_hash` — PASS (Argon2id hash rotated, old password rejected, new password accepted)
- `test_enquiry_lifecycle_spam_xss_and_sqli` — PASS (honeypot dropped, excessive links blocked, duplicate `409`, rate limit `429`, XSS escaped, SQLi parameterized, zero passwords in audit events)
- `test_production_https_and_security_headers` — PASS (fail-closed weak secret check, HTTP→HTTPS `301`, HSTS, `upgrade-insecure-requests`, `nosniff`, `COOP`)

### B. Live MySQL 26.10.0 End-to-End Verification
Executed directly against live MySQL as least-privilege user `studio_app`:
- Least-privilege `DROP TABLE` denied — **PASS**
- Least-privilege `CREATE TABLE` denied — **PASS**
- Unauthenticated `/dashboard` (`302`) and `/api/enquiries` (`401`) blocked — **PASS**
- Instant bot submission blocked by signed timing token (`400`) — **PASS**
- Honeypot submission silently dropped (`id: None`) — **PASS**
- Valid customer enquiry saved to MySQL via `studio_app` — **PASS**
- Wrong password returned `401` generic error — **PASS**
- Valid owner login issued `HttpOnly; SameSite=Lax` cookie — **PASS**
- Authenticated `/dashboard` rendered XSS payload strictly as plain text with `Cache-Control: no-store` — **PASS**
- Encrypted backup created (`0600`), SHA-256 checksum verified, decrypted, and restored into `interior_studio_enquiries_restore_test` (restored both existing enquiry #3 and test enquiry #4 accurately) — **PASS**
- Pre-existing enquiry #3 preserved/restored cleanly; fresh encrypted clean backup created and verified with `--dry-run` — **PASS**

### C. Static Checks & Dependency Audit
- `py_compile` across all Python modules — **PASS**
- `node --check` across `enquiry-form.js`, `dashboard.js`, `auth.js` — **PASS**
- Static grep for `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `| safe`, inline `on*=` handlers — **CLEAN**
- Case-insensitive branding grep for `atelier`, `mercer`, `\bAM\b` — **CLEAN**
- `pip-audit -r requirements.txt` — **`No known vulnerabilities found`**

---

## 5. Updated Project Folder Structure

```
.
├── app.py
├── security.py
├── manage.py
├── validators.py
├── config/
│   ├── __init__.py
│   ├── settings.py
│   └── database.py
├── database/
│   ├── schema.sql
│   ├── migrations/002_security_and_auth.sql
│   └── create_app_user.sql
├── scripts/
│   ├── backup_db.py
│   ├── restore_db.py
│   └── schedule_backup.example
├── templates/
│   ├── base.html
│   ├── enquiry_form.html
│   ├── login.html
│   ├── change_password.html
│   ├── dashboard.html
│   ├── confirm_delete.html
│   └── error.html
├── static/
│   ├── images/
│   │   ├── hero-living-room-{960,1600}.webp / hero-living-room-1600.jpg
│   │   ├── space-kitchen-{640,1000}.webp / space-kitchen-1000.jpg
│   │   ├── space-bedroom-{640,1000}.webp / space-bedroom-1000.jpg
│   │   └── space-dining-{640,1000}.webp / space-dining-1000.jpg
│   ├── css/{style,form,auth,dashboard}.css
│   └── js/{enquiry-form,auth,dashboard}.js
├── tests/test_app.py
├── .env.example
├── .gitignore
├── requirements.txt
├── README.md
└── Application_Security_Audit_and_Upgrade_Report.md
```

---

## 6. Owner Account Setup, Backup & Production HTTPS Guide

### Create the Initial Owner Account
No default credentials exist. Run:
```bash
.venv/bin/python manage.py create-owner --username owner
```
Reset a locked or forgotten owner password:
```bash
.venv/bin/python manage.py reset-owner-password --username owner
```

### Backup & Restoration Procedure
1. Backups are written outside the project directory to `BACKUP_DIR` (`~/Backups/interior-studio-enquiries`) with `0700` dir / `0600` file permissions and Fernet encryption.
2. Run a backup manually:
   ```bash
   .venv/bin/python scripts/backup_db.py
   ```
3. Verify checksum & decryptability without altering MySQL:
   ```bash
   .venv/bin/python scripts/restore_db.py <backup.sql.enc> --dry-run
   ```
4. Restore to a target database:
   ```bash
   mysql -u root -p -e "CREATE DATABASE IF NOT EXISTS interior_studio_enquiries CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
   .venv/bin/python scripts/restore_db.py <backup.sql.enc> --target-db interior_studio_enquiries
   ```
5. Retention policy defaults to 30 days (`BACKUP_RETENTION_DAYS=30`). See `scripts/schedule_backup.example` for cron scheduling and encrypted off-site sync commands (upload only `.sql.enc` and `.sha256` files; store `BACKUP_ENCRYPTION_KEY` separately).

### Production HTTPS Deployment Checklist
1. Set environment variables: `APP_ENV=production`, strong unique `SECRET_KEY` (>=32 random chars), `FLASK_DEBUG=0`, `FORCE_HTTPS=1`, `SESSION_COOKIE_SECURE=1`, `ENABLE_HSTS=1`, `TRUST_PROXY_COUNT=1`.
2. Run Flask behind a production WSGI server (e.g., `gunicorn -w 2 -b 127.0.0.1:8000 app:app`).
3. Terminate TLS at Nginx or Caddy with valid certificates (e.g., Let's Encrypt), forwarding `X-Forwarded-Proto` and `X-Forwarded-For`.
4. Enable `DB_SSL_MODE=VERIFY_IDENTITY` and `DB_SSL_CA` when MySQL is remote, and restrict firewall access so port `3306` is never exposed publicly.
5. Configure cron + encrypted off-site storage for daily backups and test restoration periodically.
