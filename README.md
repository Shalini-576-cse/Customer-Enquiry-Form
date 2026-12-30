# Interior Design Studio — Enquiry Management Web Application

A minimal, refined, responsive enquiry management web application built with **HTML, CSS, JavaScript**, **Python (Flask)**, and **MySQL**.

For the full architecture, feature, security, database, configuration, setup, and operations guide, see [Complete Project Documentation](PROJECT_DOCUMENTATION.md).

## Key Features

- **Customer Enquiry Page (`/`)**
  - Editorial luxury residential aesthetic with optimized responsive WebP/JPEG photography.
  - Collects Name, Phone, Email, Service, and Message with accessible client-side and server-side validation.
  - Spam protection via honeypot field, signed submission timing token, content heuristics, duplicate detection, and MySQL-backed per-IP rate limiting.
  - Stores enquiries securely with default status `New`.
- **Owner Authentication & Access Control**
  - One-time initial owner registration at `/register`, disabled permanently after first setup.
  - Dedicated owner sign-in page (`/login`) with **Argon2id** password hashing and no public registration.
  - Every dashboard page and enquiry-management API endpoint requires an authenticated owner session.
  - Session hardening: HTTP-only cookies, SameSite=Lax, `Secure` cookies in production, idle + absolute timeouts, session regeneration on login/password change, CSRF tokens, and `Cache-Control: no-store`.
  - Brute-force protection: progressive delays, per-user/IP rate limits, temporary account lockout, generic error messages, and redacted audit logging.
  - Authenticated password change (`/account/password`) and CSRF-protected sign-out (`POST /logout`).
- **Owner Dashboard (`/dashboard`)**
  - Responsive enquiries table (stacked card layout on mobile), newest first.
  - Search by customer name or phone number, and filter by `New`, `Contacted`, or `Closed`.
  - Inline status updates persisted to MySQL.
  - Permanent deletion with a native confirmation dialog (and non-JS confirmation fallback).
- **Encrypted Backups & Recovery**
  - `scripts/backup_db.py` creates Fernet-encrypted backups with SHA-256 checksums, `0600` permissions, and configurable retention pruning.
  - `scripts/restore_db.py` verifies checksums, decrypts, and restores to a target database.

## Project Structure

```
.
├── app.py                              # Flask app factory, routes, auth, headers, spam checks
├── security.py                         # Argon2id, password policy, CSRF, rate limits, audit log
├── manage.py                           # CLI: migrate, create-owner, reset-owner-password, purge
├── validators.py                       # Shared allow-lists and server-side input validation
├── config/
│   ├── __init__.py
│   ├── settings.py                     # Development HTTP vs production HTTPS configuration
│   └── database.py                     # MySQL TLS config & prepared-statement queries
├── database/
│   ├── schema.sql                      # Full schema (enquiries, owners, auth_events, rate_limits)
│   ├── migrations/
│   │   └── 002_security_and_auth.sql   # Migration for existing enquiries databases
│   └── create_app_user.sql             # Least-privilege MySQL user template
├── scripts/
│   ├── backup_db.py                    # Encrypted MySQL backup script
│   ├── restore_db.py                   # Checksum verification & restore script
│   └── schedule_backup.example         # Example cron / off-site sync schedule (not auto-enabled)
├── templates/
│   ├── base.html
│   ├── enquiry_form.html
│   ├── login.html
│   ├── change_password.html
│   ├── dashboard.html
│   ├── confirm_delete.html
│   └── error.html
├── static/
│   ├── images/                         # Optimized responsive WebP & JPEG interior photography
│   ├── css/
│   │   ├── style.css
│   │   ├── form.css
│   │   ├── auth.css
│   │   └── dashboard.css
│   └── js/
│       ├── enquiry-form.js
│       ├── auth.js
│       └── dashboard.js
├── tests/
│   └── test_app.py
├── Application_Security_Audit_and_Upgrade_Report.md
├── .env.example
└── requirements.txt
```

## Setup & Local Execution

### 1. Create Database & Least-Privilege User

Apply the schema (MySQL 8.0+ / 9.x / 26.x):

```bash
mysql -u root -p < database/schema.sql
```

If upgrading an existing database that already contains `enquiries`:

```bash
mysql -u root -p < database/migrations/002_security_and_auth.sql
```

Create a least-privilege application user (edit the placeholder password in `database/create_app_user.sql` first):

```bash
mysql -u root -p < database/create_app_user.sql
```

### 2. Configure Environment Variables

```bash
cp .env.example .env
chmod 600 .env
```

Set `SECRET_KEY`, `DB_USER` (`studio_app`), `DB_PASSWORD`, and `BACKUP_ENCRYPTION_KEY`:

```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
.venv/bin/python scripts/backup_db.py --generate-key
```

### 3. Install Python Dependencies

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 4. Create the Initial Owner Account

Create the initial owner account through the private one-time registration page at `http://127.0.0.1:5001/register` after starting the app in the next step. It is permanently disabled after the first successful setup. The CLI can also initialize an account before starting the app:

```bash
python3 manage.py create-owner --full-name "Studio Owner" --email owner@example.com
```

You will be prompted securely for a strong password (minimum 12 characters with uppercase, lowercase, number, and special character).

### 5. Run the Application Locally (HTTP Development)

```bash
python3 app.py
```

- Customer Enquiry Page: `http://127.0.0.1:5001/`
- Owner Login: `http://127.0.0.1:5001/login`
- Protected Owner Dashboard: `http://127.0.0.1:5001/dashboard`

*(Port `5001` avoids conflicts with macOS AirPlay Receiver on port `5000`; override with `PORT` in `.env`.)*

## Encrypted Backup & Restoration

Create a backup (stored separately from the DB at `BACKUP_DIR`):

```bash
python3 scripts/backup_db.py
```

Verify checksum and decryptability without modifying MySQL:

```bash
python3 scripts/restore_db.py /path/to/enquiries_backup_YYYYMMDDTHHMMSSZ.sql.enc --dry-run
```

Restore to a target database:

```bash
python3 scripts/restore_db.py /path/to/enquiries_backup_YYYYMMDDTHHMMSSZ.sql.enc --target-db interior_studio_enquiries
```

See `scripts/schedule_backup.example` for cron and encrypted off-site sync examples. Scheduling is **not** automatically installed.

## Production HTTPS Deployment

Set these values in your production environment:

```dotenv
APP_ENV=production
FLASK_DEBUG=0
FORCE_HTTPS=1
SESSION_COOKIE_SECURE=1
ENABLE_HSTS=1
TRUST_PROXY_COUNT=1
```

Serve Flask behind a production WSGI server (e.g., Gunicorn) and a TLS-terminating reverse proxy (e.g., Nginx or Caddy) with valid HTTPS certificates. Enable `DB_SSL_MODE=VERIFY_IDENTITY` and `DB_SSL_CA` when connecting to a remote MySQL server.

## Running Automated Tests

```bash
.venv/bin/python -m unittest discover -s tests -v
```
