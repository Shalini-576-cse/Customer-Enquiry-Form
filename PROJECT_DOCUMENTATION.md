# Customer Enquiry Form — Complete Project Documentation

## 1. Project summary

This project is a web application for an interior design studio. Prospective customers can send an enquiry through a public page. An authenticated administrator can review enquiries, search and filter them, update their status, and delete records. The application also includes one-time initial administrator setup, protected login, password changes, security event logging, rate limiting, and encrypted database backup and restore utilities.

The application is a server-rendered Flask site with a small amount of browser JavaScript. MySQL stores enquiries, administrator accounts, authentication audit events, and rate-limit state. It is intended to run locally for development and behind HTTPS and a production WSGI server when deployed.

## 2. Technology choices and why they are used

| Technology | Use in this project | Reason |
| --- | --- | --- |
| Python 3 | Application and command-line tools | Clear, widely supported language with a mature web and database ecosystem. |
| Flask 3.x | HTTP routing, request handling, sessions, and response hooks | A small framework fits this focused application and makes request behavior explicit. |
| Jinja templates | Server-rendered pages in `templates/` | Keeps page structure reusable and renders customer/admin data on the server. |
| HTML, CSS, JavaScript | Forms, responsive presentation, and dashboard interactions | Browser-native technologies avoid a frontend build system and keep deployment simple. |
| MySQL / InnoDB | Persistent application data | Provides transactions, constraints, indexes, and dependable relational storage. |
| `mysql-connector-python` | Python-to-MySQL connection and prepared statements | Official MySQL connector supports parameterized SQL and database transactions. |
| `python-dotenv` | Load local configuration from `.env` | Separates local secrets and environment-specific values from source code. |
| `argon2-cffi` | Password hashing and verification | Argon2id is a memory-hard password hashing scheme that raises the cost of offline guessing. |
| `cryptography` | Fernet encryption for database backups | Provides authenticated symmetric encryption for backup files. |
| Python `unittest` | Automated application tests | Built-in test framework; no separate test runner is required. |
| Werkzeug `ProxyFix` | Optional trusted reverse-proxy handling | Allows forwarded request metadata to be honored when the deployment has a known proxy topology. |

The project does not use npm, a JavaScript framework, an ORM, Flask-WTF, or a separate frontend bundler. SQL is kept in the database helper module and schema/migration files. CSRF protection is implemented in project code using a session token.

## 3. Architecture and request flow

```text
Browser
  ├── public enquiry page and form
  ├── login / one-time registration / password form
  └── authenticated dashboard and browser API calls
          │ HTTP(S)
          ▼
Flask application (app.py)
  ├── request hooks: HTTPS policy, session loading, CSRF, security headers
  ├── validators.py: server-side input validation
  ├── security.py: password, CSRF, spam, rate-limit, and audit helpers
  ├── config/database.py: prepared SQL, transactions, and row formatting
  └── Jinja templates + static CSS/JavaScript/images
          │ MySQL connector
          ▼
MySQL database: enquiries, admins, auth_events, rate_limits

Separate operator tools: manage.py, scripts/backup_db.py, scripts/restore_db.py
```

For a customer form submission, Flask validates and normalizes the payload, checks the CSRF token and signed form timing token, applies spam/rate controls, and inserts the enquiry with status `New`. For administration, the login flow checks account state and a password hash before establishing a signed Flask session. Protected routes resolve the current administrator and reject stale or expired sessions. Mutations require CSRF validation.

The browser is not trusted to enforce validation or authorization. Client-side checks improve feedback, while the server repeats validation and access checks before database operations.

## 4. Repository map

| Path | Responsibility |
| --- | --- |
| `app.py` | Flask application factory, routes, authentication/session enforcement, request hooks, HTTP error handling, and security response headers. |
| `security.py` | Argon2 password hashing, password policy, CSRF tokens, signed form timing tokens, login/enquiry rate limiting, spam heuristics, safe redirects, and security audit helpers. |
| `validators.py` | Shared server-side validation and normalization for enquiry fields, admin registration, status values, search, and filters. |
| `config/settings.py` | Reads environment configuration and applies development/production defaults and validation. |
| `config/database.py` | MySQL connection setup, prepared statements, transactions, enquiry/admin data operations, setup-state handling, audit logging, and persistent rate-limit operations. |
| `database/schema.sql` | Full schema for a fresh database. |
| `database/migrations/` | Incremental SQL changes for existing installations. Apply these with a database account that can alter schema. |
| `database/create_app_user.sql` | Template for a restricted MySQL application account. Review and replace its placeholders before use. |
| `templates/` | Jinja pages for enquiry, authentication, dashboard, delete confirmation, and errors. |
| `static/css/` | Page styling for the public form, authentication, and dashboard. |
| `static/js/` | Browser-side form and dashboard behavior. Server-side checks remain authoritative. |
| `static/images/` | Site photography and other image assets. |
| `manage.py` | Administrative CLI for schema setup, account initialization/password reset, and rate-limit cleanup. |
| `scripts/backup_db.py` | Creates encrypted database dumps and prunes old backups according to retention settings. |
| `scripts/restore_db.py` | Verifies and decrypts backup files, supports a non-mutating dry run, and restores to a selected database. |
| `scripts/schedule_backup.example` | Example cron/off-site sync configuration. It is not installed or enabled automatically. |
| `tests/test_app.py` | Unit and Flask test-client coverage using a fake database implementation. |
| `.env.example` | Configuration template containing placeholders only. The real `.env` file must remain private. |
| `README.md` | Short project introduction and common setup instructions. |
| `ADMIN_AUTHENTICATION_IMPLEMENTATION_REPORT.md` | Implementation notes for administrator authentication. |
| `Application_Security_Audit_and_Upgrade_Report.md` | Security review and upgrade notes. |

## 5. Features and behavior

### Public customer enquiries

- The home route (`/`) renders the enquiry form and accepts a regular form submission.
- `POST /api/enquiries` accepts a JSON enquiry submission.
- Expected fields are customer name, phone, email, requested service, and message. Values are normalized and checked on the server.
- Accepted enquiries are stored with status `New` and a database-created timestamp.
- Duplicate checks, a hidden honeypot, a signed submission timestamp, a minimum completion time, message heuristics, and per-IP limits reduce automated spam.
- The database uses an enum for status values: `New`, `Contacted`, and `Closed`.

### Administrator setup and authentication

- `/register` is intended for the first administrator only. A database setup marker prevents the public registration page from reopening after initial setup, including if an administrator is later removed.
- Setup uses a database advisory lock and a transaction to serialize concurrent attempts. The unique email constraint is an additional database-level safeguard.
- Existing installations with an administrator but without the permanent setup marker are treated as initialized and get the marker recorded.
- `/login` authenticates an approved account using its Argon2id password hash. Missing-account checks also perform dummy password verification to reduce timing differences. Errors are intentionally generic.
- `/logout` accepts `POST` and requires CSRF validation.
- `/account/password` is available to an authenticated administrator. A password change rotates the password hash and invalidates the current session state.
- `manage.py reset-owner-password` provides an operator recovery path when the password is lost.

### Dashboard and enquiry management

- `/dashboard` displays enquiries newest first.
- Search can match customer name or phone; status filters use the three supported values.
- Administrators can update status or delete an enquiry from the dashboard.
- Equivalent JSON API routes are protected by administrator authentication and CSRF checks for mutations.
- Delete confirmation is presented in the browser and also has a server-rendered fallback.

### Encrypted backup and restore

- `scripts/backup_db.py` calls MySQL dump tooling, encrypts the dump using Fernet, writes a SHA-256 checksum sidecar, applies restrictive file permissions, and removes expired backups according to retention configuration.
- `scripts/restore_db.py` checks the checksum before decrypting. `--dry-run` verifies the backup without changing MySQL; `--target-db` selects the restore database.
- Scheduling is an operator task. The example schedule file is documentation and is not automatically installed.
- Store the encryption key separately from backup files. Losing the key makes encrypted backups unrecoverable.

## 6. HTTP route reference

| Method | Path | Access | Purpose |
| --- | --- | --- | --- |
| `GET`, `POST` | `/` | Public | Display and submit the customer enquiry form. |
| `POST` | `/api/enquiries` | Public, spam/CSRF guarded | Create an enquiry using JSON. |
| `GET`, `POST` | `/register` | Public only while initial setup is incomplete | Create the first administrator. |
| `GET`, `POST` | `/login` | Public | Sign in an approved administrator. |
| `POST` | `/logout` | Authenticated, CSRF protected | End the current session. |
| `GET`, `POST` | `/account/password` | Authenticated, CSRF protected on mutation | Change the current administrator password. |
| `GET` | `/dashboard` | Authenticated | View and search/filter enquiries. |
| `GET` | `/api/enquiries` | Authenticated | List enquiries as JSON. |
| `PATCH` | `/api/enquiries/<id>/status` | Authenticated, CSRF protected | Change an enquiry status. |
| `DELETE` | `/api/enquiries/<id>` | Authenticated, CSRF protected | Delete an enquiry. |
| `POST` | `/dashboard/enquiries/<id>/status` | Authenticated, CSRF protected | Update status from the HTML dashboard. |
| `GET`, `POST` | `/dashboard/enquiries/<id>/delete` | Authenticated; POST is CSRF protected | Confirm and delete an enquiry. |

The application also returns controlled responses for 404, 405, 413, and 500 errors. Error responses do not intentionally expose database credentials or stack traces to visitors.

## 7. Database design

The default database name is `interior_studio_enquiries`. Tables use InnoDB and `utf8mb4`.

### `enquiries`

Stores customer-submitted data: auto-increment ID, name, phone, email, service, message, status, and creation timestamp. Indexes support chronological dashboard listing, status filtering, and name/phone lookup.

### `admins`

Stores administrator identity and authentication metadata: full name, unique email, password hash, role, approval status, failed-attempt and lockout state, password-change time, last-login time, optional reviewer metadata, and creation timestamp. The password itself is never stored. The schema supports `owner` and `admin` roles and `pending`, `approved`, and `rejected` approval states.

### `auth_events`

Stores authentication/security audit entries such as event type, attempted username, IP address, user agent, brief details, and timestamp. A reserved event type also records the permanent initial setup marker. Avoid putting passwords, session cookies, or full sensitive form content in audit details.

### `rate_limits`

Stores persistent rate-limit buckets keyed by a hashed/derived bucket key and action, along with attempt counts, time window metadata, and a block-until time. Expired records can be purged with the CLI.

### Migrations and permissions

For a new database, `database/schema.sql` defines the full schema. Existing databases should use the applicable migration files in order; inspect their comments and current database state before applying. Migration changes require a MySQL account with schema privileges. The running app should use the restricted `studio_app` account and should not connect as MySQL root. The migration `003_admins_table.sql` adds the administrator table and adjusts the authentication event username column; it does not delete the legacy `owners` table.

## 8. Security controls

- **Password storage:** Argon2id configured with time cost 3, memory cost 65,536 KiB, parallelism 2, 32-byte output, and a 16-byte salt. The library encodes salt and parameters in the stored hash.
- **Password policy:** 12–128 characters, uppercase and lowercase letters, a digit, a symbol, no username inclusion, and common-password rejection.
- **CSRF:** random per-session token, constant-time comparison, hidden form fields and supported request headers. State-changing routes require a valid token.
- **Sessions:** signed Flask cookie; HTTP-only and SameSite=Lax; `Secure` in production; default absolute lifetime 8 hours and idle timeout 30 minutes. Login/password changes reset session state. Sessions are rejected when the account is gone or its password has changed.
- **Login defense:** generic failures, dummy hash verification for unknown accounts, per-IP and per-account limits, temporary lockouts, and audit events.
- **Enquiry abuse defense:** honeypot, signed timestamp token, minimum submit duration, duplicate detection, message heuristics, and persistent per-IP request limits.
- **SQL safety:** parameterized/prepared statements for variable query values; validated status values and input lengths.
- **HTTP hardening:** content security policy and related browser security headers, including frame/content-type/referrer/permissions controls; no-store behavior on sensitive pages; optional HSTS when enabled for production HTTPS.
- **Transport:** HTTPS enforcement and secure cookies are production defaults. Configure proxy trust only for the actual number of trusted reverse proxies.
- **Error handling:** user-facing errors are controlled, and security logging avoids storing secrets.
- **Backups:** Fernet authenticated encryption, checksum sidecars, and restrictive local permissions.

These protections reduce common risks but do not replace secure server administration, patching, monitoring, tested backups, HTTPS certificate management, or least-privilege database credentials.

## 9. Configuration reference

Copy `.env.example` to `.env`; replace placeholders and restrict file permissions. Do not commit `.env` or place real credentials in documentation.

| Variable | Purpose / notes |
| --- | --- |
| `APP_ENV` | `development` or `production`. Production forces debug off and defaults HTTPS/cookie protections on. |
| `SECRET_KEY` | Flask signing secret. Production requires a unique random value of at least 32 characters. |
| `FLASK_DEBUG` | Enables local debug mode only; ignored as an enable switch in production. |
| `PORT` | Development server port; example uses `5001`. |
| `FORCE_HTTPS` | Redirect/require HTTPS. Enable behind a correctly configured TLS proxy in production. |
| `SESSION_COOKIE_SECURE` | Restricts session cookie to HTTPS. Keep enabled in production. |
| `SESSION_COOKIE_SAMESITE` | SameSite cookie policy; template value is `Lax`. |
| `ENABLE_HSTS` | Enables HSTS response header in production when HTTPS is correctly deployed. |
| `TRUST_PROXY_COUNT` | Number of trusted proxy hops. Do not trust forwarded headers from arbitrary clients. |
| `SESSION_LIFETIME_HOURS` | Absolute session lifetime; default 8 hours. |
| `SESSION_IDLE_MINUTES` | Idle session timeout; default 30 minutes. |
| `LOGIN_MAX_ATTEMPTS_USER`, `LOGIN_MAX_ATTEMPTS_IP` | Account and IP login attempt ceilings. |
| `LOGIN_WINDOW_MINUTES`, `LOGIN_LOCKOUT_MINUTES` | Login counting window and lockout duration. |
| `ENQUIRY_MAX_PER_15M`, `ENQUIRY_MAX_PER_HOUR` | Per-IP public submission limits. |
| `ENQUIRY_MIN_SUBMIT_SECONDS` | Minimum time before a form can be accepted. |
| `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD`, `DB_NAME` | MySQL connection settings. Use a least-privilege application account. |
| `DB_SSL_MODE`, `DB_SSL_CA`, `DB_SSL_CERT`, `DB_SSL_KEY` | Optional MySQL TLS settings; use certificate and identity verification for remote production databases. |
| `BACKUP_ENCRYPTION_KEY` | Fernet key for backup encryption. Generate with the backup script and keep outside the backup location. |
| `BACKUP_DIR`, `BACKUP_RETENTION_DAYS` | Backup destination and local retention period. |
| `BACKUP_DB_USER`, `BACKUP_DB_PASSWORD` | Optional credentials for dump/restore commands, separate from application credentials. |
| `OWNER_PASSWORD` | Optional non-interactive CLI bootstrap/reset password. Prefer interactive prompting; never leave this set in a shared environment. |

## 10. Installation and first run

These steps describe a fresh environment. Existing deployments should preserve their database and apply the correct migration instead of recreating data.

1. Install a supported Python 3 release and MySQL 8.x or compatible server. The backup tools also need MySQL dump/client command-line utilities available on `PATH` (or discoverable by the script).
2. Create/configure the database schema. For a fresh setup, an administrator can run `mysql -u root -p < database/schema.sql`. For an existing database, review and apply migrations in order. Schema setup needs a privileged database account.
3. Create the restricted app database user using the reviewed `database/create_app_user.sql` template and a strong unique password. Grant only the privileges the application requires. Keep schema migration credentials separate.
4. Prepare the environment and install dependencies:

   ```bash
   cp .env.example .env
   chmod 600 .env
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

5. Set database details, a generated `SECRET_KEY`, and backup settings in `.env`. Generate a Fernet key with `.venv/bin/python scripts/backup_db.py --generate-key` if encrypted backups will be used.
6. Start the app:

   ```bash
   PORT=5001 .venv/bin/python app.py
   ```

7. On the first installation, visit `http://127.0.0.1:5001/register` and create the first administrator. Alternatively, before startup, run `.venv/bin/python manage.py create-owner --full-name "Studio Owner" --email owner@example.com` and follow the secure password prompt. Initial registration is one-time. Afterward, use `/login`.
8. Verify the customer form at `/`, then sign in and verify `/dashboard`.

This checkout already has the initial administrator setup marker in its local database. A fresh clone connected to that same database will therefore show login rather than reopening public registration. For the administrator account that was registered during setup, use the password chosen at registration. Passwords are not documented or recoverable from the hash; the CLI reset command is the recovery path.

## 11. Common operations

### Run locally

```bash
PORT=5001 .venv/bin/python app.py
```

The built-in Flask server is for development, not internet-facing production use. The default app port is 5001 to avoid common local port conflicts.

### Run automated tests

```bash
.venv/bin/python -m unittest discover -s tests -v
```

The test suite uses Flask’s test client and an in-memory fake database for many route and security tests. It does not by itself prove connectivity to a production MySQL server or validate a live deployment.

### CLI commands

```bash
.venv/bin/python manage.py migrate
.venv/bin/python manage.py create-owner --full-name "Studio Owner" --email owner@example.com
.venv/bin/python manage.py reset-owner-password --email owner@example.com
.venv/bin/python manage.py purge-rate-limits --hours 24
```

`migrate` applies the current full schema statements through the configured app connection. Because it uses the app credentials, those credentials must have the needed schema permissions for this command; in a least-privilege deployment, a DBA should apply schema migrations separately. Account creation and reset prompt for a strong password unless `OWNER_PASSWORD` is explicitly supplied.

### Create and verify a backup

```bash
.venv/bin/python scripts/backup_db.py
.venv/bin/python scripts/restore_db.py /path/to/backup.sql.enc --dry-run
```

Restore only after confirming the target and retaining a known-good copy:

```bash
.venv/bin/python scripts/restore_db.py /path/to/backup.sql.enc --target-db interior_studio_enquiries
```

## 12. Production deployment

1. Set `APP_ENV=production`, a unique strong `SECRET_KEY`, and keep `FLASK_DEBUG=0`.
2. Use a production WSGI server such as Gunicorn or uWSGI behind a TLS-terminating proxy such as Nginx or Caddy. Do not expose Flask’s development server directly to the internet.
3. Enable HTTPS enforcement, secure cookies, and HSTS only once HTTPS and proxy behavior are correct. Set `TRUST_PROXY_COUNT` to the exact trusted proxy count.
4. Configure MySQL TLS identity verification for remote databases and use a least-privilege app account.
5. Keep `.env`, backup keys, database dumps, logs, and restore credentials out of source control and public web paths.
6. Schedule backups using a reviewed system scheduler, monitor job results, store a protected off-site copy, and periodically test restore into a non-production target.
7. Use service supervision, resource limits, log rotation, dependency updates, database backups, and monitoring appropriate for the deployment.

## 13. Test coverage and current status

The automated tests cover registration validation and one-time state, registration database ID handling, login errors and lockouts, brute-force throttling, password change/session behavior, access control, enquiry lifecycle and spam/XSS/SQL-injection cases, production HTTPS/security headers, and shared validators. At the time this guide was written, the suite completed with **10 tests passing**.

The test suite is not an end-to-end browser test and does not exercise a real external MySQL instance for every test. Production rollout should separately verify the configured database grants, HTTPS/proxy behavior, backup and restore, actual login, and operational logging.

## 14. Known limits and operational decisions

- There is no two-factor authentication or email-based password reset. Lost passwords are reset by an authorized operator through the CLI.
- Public admin registration is intentionally disabled after initial setup. Additional admin provisioning/approval is not exposed as a public self-service flow.
- Backup scheduling and off-site upload are examples only; operators must configure and monitor them.
- Rate limits depend on the application’s view of client IP. Reverse-proxy trust must be configured accurately or limits may group clients incorrectly.
- Local development uses HTTP and a generated fallback secret if no secret is configured; production must supply a stable secret and HTTPS.
- Availability, scaling, monitoring, and infrastructure-level access control depend on the deployment environment and are outside the Flask application itself.

## 15. Troubleshooting

| Symptom | Checks |
| --- | --- |
| Database connection error | Confirm MySQL is running, `.env` values are loaded, database exists, user host grants match, and credentials are correct. |
| `Registration is temporarily unavailable` | Check application logs and MySQL grants/schema. Confirm `admins` and `auth_events` exist and the app user can read/write required tables. Do not retry by creating duplicate accounts; inspect `/register` state and use the configured login/reset flow. |
| Registration redirects to login | Initial setup has already been completed. Sign in with the existing account or use the operator password reset command. |
| Login is temporarily blocked | Wait for the configured lockout window or have an authorized operator inspect/reset the account’s rate-limit/lockout state. Avoid repeated guesses. |
| Backup command cannot find dump utility | Install MySQL client utilities and ensure `mysqldump`/`mariadb-dump` is on `PATH`. |
| Backup decryption/checksum fails | Confirm the correct Fernet key and matching checksum sidecar; treat a mismatch as a damaged or altered backup. |
| Secure cookies appear to cause a local login loop | Local HTTP should use development settings. In production, ensure the browser is using HTTPS and proxy headers are trusted only from the configured proxy. |

For further implementation detail, see `ADMIN_AUTHENTICATION_IMPLEMENTATION_REPORT.md` and `Application_Security_Audit_and_Upgrade_Report.md`.
