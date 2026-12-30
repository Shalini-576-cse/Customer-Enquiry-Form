# Admin Authentication Implementation Report

## Existing implementation

The application already had Flask owner sign-in, Argon2id password helpers, CSRF tokens, session rotation and expiry, login throttling, password changes, and server-side guards on dashboard and enquiry-management routes. The existing database layer and current schema used the `admins` table, but `app.py` and the tests still referenced an older `owners` table and username-based login. There was no public initial registration route.

## Files changed

- `app.py`: connected session and login checks to the existing `admins` table; added one-time `/register`; retained CSRF, throttling, session, and route guards.
- `config/database.py`: added persistent setup-state reads and an atomic initial-owner creation operation using a MySQL advisory lock, the existing unique email constraint, and a permanent setup marker.
- `templates/login.html`: changed sign-in to email and conditionally shows initial setup.
- `templates/register.html`: added the styled registration form.
- `static/css/auth.css`, `static/js/auth.js`: added registration feedback and client-side password confirmation.
- `manage.py`: aligned owner setup and password reset commands with email-based admin records.
- `database/migrations/003_admins_table.sql`: removed the legacy `DROP TABLE owners` statement so applying the migration cannot delete old owner records.
- `tests/test_app.py`: updated auth test fixtures and added registration validation, hashing, one-time restriction, and restart-state coverage.

## Database changes and setup state

The application uses the existing MySQL `admins` table with its unique email key. Registration does not create or reset tables and does not touch enquiry records. The setup-completed state is a permanent `initial_admin_setup_completed` marker row in the existing `auth_events` table. For an existing database that has an admin but lacks the marker, the first setup-state check writes the marker. The marker is not removed when an admin is deleted, so public setup cannot reopen through normal application operations.

`create_initial_owner` acquires a MySQL advisory lock, checks the marker and existing admins, then inserts the owner and marker in the same transaction. A unique email constraint remains the final duplicate guard. The existing custom CSRF implementation is used; no additional package was needed. No customer data migration or destructive reset is part of this implementation.

## Registration and login workflow

`GET /register` is available only while setup is incomplete. `POST /register` checks CSRF, validates full name and email, enforces the existing strong-password rules, confirms the password, hashes with Argon2id, and creates the owner. A second request is rejected by the database-backed setup check and redirected to `/login`.

Sign-in accepts an email address and password. Unknown emails and incorrect passwords share the same response. Existing login rate limits and account lockout remain in force. On success, the app clears and rebuilds the session and applies the existing idle and absolute expiration settings. Logout remains CSRF-protected and clears the session cookie.

## Access protection

Dashboard pages, enquiry APIs, status changes, deletions, and password changes retain server-side authentication decorators. Session validation now loads the admin by database ID and requires an approved owner role. The existing regression tests cover unauthenticated access to dashboard and enquiry APIs.

## Verification

Executed:

- `.venv/bin/python -m compileall -q app.py config/database.py manage.py validators.py` — passed.
- `.venv/bin/python -m unittest discover -s tests -v` — 10 tests passed.
- The registration test covers required fields, invalid email, weak password, password mismatch, successful registration, Argon2id hash storage, blocked second registration, hidden setup link after completion, email login, dashboard access, and setup state after creating a fresh app instance.
- Existing tests cover generic invalid login responses, lockout, logout, password changes, protected dashboard/API access, enquiry lifecycle, and security headers.

The live database initially had the legacy `owners` table but no `admins` table. A MySQL administrator applied `database/migrations/003_admins_table.sql`; the legacy `owners` table was retained. The configured app account then queried the database successfully. The database contained 2 enquiries, and both remain present. During the first real registration, the admin and setup marker were committed, but the handler displayed a temporary error because the database helper returned the audit marker ID instead of the admin ID. The helper now saves and returns the admin ID immediately after the admin insert. This is covered by a regression test. The database has 1 admin and 1 setup marker; no email, name, or password values are included in this report.

The 10 automated tests pass. The login page returns HTTP 200, and direct registration now redirects to login because the first registration was committed. The real login password was not available for a sign-in test; use the email and password entered during the first registration.

## Current setup and restart

Initial registration is complete. Sign in at `http://127.0.0.1:5001/login` with the email and password entered during registration. Public registration is now disabled permanently.

To restart the development app from the project directory:

```bash
PORT=5001 .venv/bin/python app.py
```

Use `http://127.0.0.1:5001/login` for email sign-in.
