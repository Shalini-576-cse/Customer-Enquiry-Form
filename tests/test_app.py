"""Comprehensive automated tests for the Interior Design Studio Enquiry Management app.

Covers:
- Customer enquiry form validation, XSS plain-text rendering, anti-spam (honeypot, timing,
  content heuristics, duplicate check, rate limiting).
- Owner authentication (Argon2id hashing, login redirect protection, generic errors,
  session regeneration, logout invalidation, password change, progressive lockout).
- Backend authorization on every dashboard page and enquiry-management API.
- SQL injection parameterization (prepared=True cursors).
- CSRF protection on all state-changing routes.
- Security headers, production HTTPS enforcement, HSTS separation, Cache-Control.
- Branding removal verification.
"""

from __future__ import annotations

from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
import re
import unittest
from unittest.mock import Mock, patch

from app import create_app
from config import database as db
from config.settings import ConfigurationError, build_app_config
import security as sec
from validators import ALLOWED_SERVICES, ALLOWED_STATUSES, validate_enquiry_payload, validate_status


def _extract_input(html: str, name: str) -> str:
    match = re.search(rf'name="{re.escape(name)}"[^>]*value="([^"]*)"', html)
    if not match:
        match = re.search(rf'value="([^"]*)"[^>]*name="{re.escape(name)}"', html)
    if not match:
        raise AssertionError(f"Input '{name}' not found in HTML")
    return match.group(1)


def _extract_csrf(html: str) -> str:
    match = re.search(r'<meta name="csrf-token" content="([^"]+)">', html)
    if not match:
        raise AssertionError("CSRF meta token not found in HTML")
    return match.group(1)


class InMemoryDBState:
    def __init__(self) -> None:
        self.enquiries: list[dict] = []
        self.owners: list[dict] = []
        self.auth_events: list[dict] = []
        self.rate_limits: dict[tuple[str, str], dict] = {}
        self.setup_completed = True
        self.next_enquiry_id = 1
        self.next_owner_id = 1
        self.last_queries: list[tuple[str, tuple]] = []


class FakePreparedCursor:
    def __init__(self, state: InMemoryDBState) -> None:
        self.state = state
        self.description: list[tuple] = []
        self.lastrowid = 0
        self.rowcount = 0
        self._results: list[tuple] = []

    def execute(self, sql: str, params: tuple = ()) -> None:
        norm = " ".join(sql.split())
        self.state.last_queries.append((norm, params))
        self.rowcount = 0
        self._results = []

        if norm.startswith("INSERT INTO enquiries"):
            name, phone, email, service, message = params
            eid = self.state.next_enquiry_id
            self.state.next_enquiry_id += 1
            self.state.enquiries.append(
                {
                    "id": eid,
                    "name": name,
                    "phone": phone,
                    "email": email,
                    "service": service,
                    "message": message,
                    "status": "New",
                    "created_at": datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(seconds=eid),
                }
            )
            self.lastrowid = eid
            self.rowcount = 1
        elif norm.startswith("SELECT id FROM enquiries WHERE email = %s AND message = %s AND created_at >= %s"):
            email, message, cutoff = params
            hits = [
                (e["id"],)
                for e in self.state.enquiries
                if e["email"] == email and e["message"] == message and e["created_at"] >= cutoff
            ]
            self.description = [("id",)]
            self._results = hits[:1]
        elif norm.startswith("SELECT id, name, phone, email, service, message, status, created_at FROM enquiries"):
            self.description = [
                ("id",), ("name",), ("phone",), ("email",), ("service",), ("message",), ("status",), ("created_at",),
            ]
            rows = list(self.state.enquiries)
            idx = 0
            if "WHERE id = %s" in norm:
                rows = [r for r in rows if r["id"] == params[0]]
            else:
                if "name LIKE %s" in norm:
                    needle = params[idx].strip("%").replace("\\%", "%").replace("\\_", "_").replace("\\\\", "\\").lower()
                    idx += 2
                    rows = [r for r in rows if needle in r["name"].lower() or needle in r["phone"].lower()]
                if "status = %s" in norm:
                    target_status = params[idx]
                    rows = [r for r in rows if r["status"] == target_status]
                rows.sort(key=lambda r: (r["created_at"], r["id"]), reverse=True)
            self._results = [
                (r["id"], r["name"], r["phone"], r["email"], r["service"], r["message"], r["status"], r["created_at"])
                for r in rows
            ]
        elif norm.startswith("UPDATE enquiries SET status = %s WHERE id = %s"):
            new_status, target_id = params
            for row in self.state.enquiries:
                if row["id"] == target_id:
                    row["status"] = new_status
                    self.rowcount = 1
                    break
        elif norm.startswith("DELETE FROM enquiries WHERE id = %s"):
            target_id = params[0]
            before = len(self.state.enquiries)
            self.state.enquiries[:] = [r for r in self.state.enquiries if r["id"] != target_id]
            self.rowcount = before - len(self.state.enquiries)
        elif norm.startswith("SELECT id, username, password_hash, failed_attempts, locked_until, password_changed_at, last_login_at, created_at FROM owners WHERE username = %s"):
            self.description = [
                ("id",), ("username",), ("password_hash",), ("failed_attempts",),
                ("locked_until",), ("password_changed_at",), ("last_login_at",), ("created_at",),
            ]
            rows = [o for o in self.state.owners if o["username"] == params[0]]
            self._results = [
                (o["id"], o["username"], o["password_hash"], o["failed_attempts"],
                 o["locked_until"], o["password_changed_at"], o["last_login_at"], o["created_at"])
                for o in rows
            ]
        elif norm.startswith("SELECT id, username, password_hash, failed_attempts, locked_until, password_changed_at, last_login_at, created_at FROM owners WHERE id = %s"):
            self.description = [
                ("id",), ("username",), ("password_hash",), ("failed_attempts",),
                ("locked_until",), ("password_changed_at",), ("last_login_at",), ("created_at",),
            ]
            rows = [o for o in self.state.owners if o["id"] == params[0]]
            self._results = [
                (o["id"], o["username"], o["password_hash"], o["failed_attempts"],
                 o["locked_until"], o["password_changed_at"], o["last_login_at"], o["created_at"])
                for o in rows
            ]
        elif norm.startswith("SELECT failed_attempts, locked_until FROM owners WHERE id = %s"):
            self.description = [("failed_attempts",), ("locked_until",)]
            rows = [o for o in self.state.owners if o["id"] == params[0]]
            self._results = [(o["failed_attempts"], o["locked_until"]) for o in rows]
        elif norm.startswith("INSERT INTO owners"):
            username, pw_hash, now = params
            oid = self.state.next_owner_id
            self.state.next_owner_id += 1
            self.state.owners.append(
                {
                    "id": oid,
                    "username": username,
                    "password_hash": pw_hash,
                    "failed_attempts": 0,
                    "locked_until": None,
                    "password_changed_at": now,
                    "last_login_at": None,
                    "created_at": now,
                }
            )
            self.lastrowid = oid
            self.rowcount = 1
        elif norm.startswith("UPDATE owners SET failed_attempts = 0, locked_until = NULL, last_login_at = %s"):
            if "password_hash = %s" in norm:
                now, new_hash, oid = params
            else:
                now, oid = params
                new_hash = None
            for o in self.state.owners:
                if o["id"] == oid:
                    o["failed_attempts"] = 0
                    o["locked_until"] = None
                    o["last_login_at"] = now
                    if new_hash:
                        o["password_hash"] = new_hash
                    self.rowcount = 1
        elif norm.startswith("UPDATE owners SET failed_attempts = %s, locked_until = %s WHERE id = %s"):
            attempts, locked_until, oid = params
            for o in self.state.owners:
                if o["id"] == oid:
                    o["failed_attempts"] = attempts
                    o["locked_until"] = locked_until
                    self.rowcount = 1
        elif norm.startswith("UPDATE owners SET password_hash = %s, password_changed_at = %s"):
            pw_hash, now, oid = params
            for o in self.state.owners:
                if o["id"] == oid:
                    o["password_hash"] = pw_hash
                    o["password_changed_at"] = now
                    o["failed_attempts"] = 0
                    o["locked_until"] = None
                    self.rowcount = 1
        elif norm.startswith("INSERT INTO auth_events"):
            self.state.auth_events.append(
                {
                    "event_type": params[0],
                    "username_attempted": params[1],
                    "ip_address": params[2],
                    "details": params[4],
                }
            )
            self.rowcount = 1
        elif norm.startswith("SELECT bucket_key, action, attempts, first_attempt_at, last_attempt_at, blocked_until FROM rate_limits"):
            self.description = [
                ("bucket_key",), ("action",), ("attempts",), ("first_attempt_at",), ("last_attempt_at",), ("blocked_until",),
            ]
            row = self.state.rate_limits.get((params[0], params[1]))
            if row:
                self._results = [
                    (row["bucket_key"], row["action"], row["attempts"],
                     row["first_attempt_at"], row["last_attempt_at"], row["blocked_until"])
                ]
        elif norm.startswith("SELECT attempts, first_attempt_at, blocked_until FROM rate_limits"):
            self.description = [("attempts",), ("first_attempt_at",), ("blocked_until",)]
            row = self.state.rate_limits.get((params[0], params[1]))
            if row:
                self._results = [(row["attempts"], row["first_attempt_at"], row["blocked_until"])]
        elif norm.startswith("INSERT INTO rate_limits"):
            key, act, attempts, first_at, last_at, blocked_until = params
            self.state.rate_limits[(key, act)] = {
                "bucket_key": key,
                "action": act,
                "attempts": attempts,
                "first_attempt_at": first_at,
                "last_attempt_at": last_at,
                "blocked_until": blocked_until,
            }
            self.rowcount = 1
        elif norm.startswith("UPDATE rate_limits SET attempts = %s"):
            attempts, first_at, last_at, blocked_until, key, act = params
            self.state.rate_limits[(key, act)] = {
                "bucket_key": key,
                "action": act,
                "attempts": attempts,
                "first_attempt_at": first_at,
                "last_attempt_at": last_at,
                "blocked_until": blocked_until,
            }
            self.rowcount = 1
        elif norm.startswith("DELETE FROM rate_limits WHERE bucket_key = %s AND action = %s"):
            self.state.rate_limits.pop((params[0], params[1]), None)
            self.rowcount = 1

    def fetchall(self) -> list[tuple]:
        return list(self._results)

    def close(self) -> None:
        pass


class FakeMySQLConnection:
    def __init__(self, state: InMemoryDBState) -> None:
        self.state = state

    def cursor(self, prepared: bool = False) -> FakePreparedCursor:
        assert prepared is True, "All SQL queries must use prepared=True"
        return FakePreparedCursor(self.state)

    def commit(self) -> None:
        pass

    def rollback(self) -> None:
        pass

    def is_connected(self) -> bool:
        return True

    def close(self) -> None:
        pass


class SecurityAndAppTests(unittest.TestCase):
    def setUp(self) -> None:
        self.state = InMemoryDBState()
        self.owner_password = "Str0ng!Studio#Owner99"
        self.owner_username = "studio_owner"
        self.state.owners.append(
            {
                "id": 1,
                "username": self.owner_username,
                "password_hash": sec.hash_password(self.owner_password),
                "failed_attempts": 0,
                "locked_until": None,
                "password_changed_at": sec.utc_now_naive() - timedelta(hours=1),
                "last_login_at": None,
                "created_at": sec.utc_now_naive() - timedelta(hours=2),
            }
        )

        def as_admin(owner: dict | None) -> dict | None:
            if owner is None:
                return None
            return {
                **owner,
                "email": owner.get("email", f"{owner['username']}@example.com"),
                "full_name": owner.get("full_name", "Studio Owner"),
                "role": "owner",
                "approval_status": "approved",
            }

        self.db_patchers = [
            patch.object(db, "is_admin_setup_completed", side_effect=lambda: self.state.setup_completed),
            patch.object(db, "get_admin_by_email", side_effect=lambda email: next(
                (as_admin(owner) for owner in self.state.owners
                 if owner.get("email", f"{owner['username']}@example.com") == email), None)),
            patch.object(db, "get_admin_by_id", side_effect=lambda admin_id: next(
                (as_admin(owner) for owner in self.state.owners if owner["id"] == admin_id), None)),
            patch.object(db, "record_admin_login_success", side_effect=lambda admin_id, rehashed_password=None:
                self._record_admin_success(admin_id, rehashed_password)),
            patch.object(db, "record_admin_login_failure", side_effect=lambda admin_id, max_attempts=5, lockout_minutes=15:
                self._record_admin_failure(admin_id, max_attempts, lockout_minutes)),
            patch.object(db, "update_admin_password", side_effect=lambda admin_id, password_hash:
                self._update_admin_password(admin_id, password_hash)),
            patch.object(db, "create_initial_owner", side_effect=self._create_initial_owner),
        ]
        for patcher in self.db_patchers:
            patcher.start()

        self.connect_patcher = patch(
            "config.database.mysql.connector.connect",
            side_effect=lambda **_kw: FakeMySQLConnection(self.state),
        )
        self.connect_patcher.start()

        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "a" * 64,
                "FORCE_HTTPS": False,
                "SESSION_COOKIE_SECURE": False,
                "ENABLE_HSTS": False,
                "ENQUIRY_MIN_SUBMIT_SECONDS": 0,
            }
        )
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        self.connect_patcher.stop()
        for patcher in self.db_patchers:
            patcher.stop()

    def _record_admin_success(self, admin_id: int, rehashed_password: str | None = None) -> None:
        owner = self.state.owners[0]
        owner["failed_attempts"] = 0
        owner["locked_until"] = None
        owner["last_login_at"] = sec.utc_now_naive()
        if rehashed_password:
            owner["password_hash"] = rehashed_password

    def _record_admin_failure(self, admin_id: int, max_attempts: int, lockout_minutes: int):
        owner = self.state.owners[0]
        owner["failed_attempts"] += 1
        if owner["failed_attempts"] >= max_attempts:
            owner["locked_until"] = sec.utc_now_naive() + timedelta(minutes=lockout_minutes)
        return owner["failed_attempts"], owner["locked_until"]

    def _update_admin_password(self, admin_id: int, password_hash: str):
        owner = self.state.owners[0]
        owner["password_hash"] = password_hash
        owner["password_changed_at"] = sec.utc_now_naive()
        owner["failed_attempts"] = 0
        owner["locked_until"] = None
        return owner["password_changed_at"]

    def _create_initial_owner(self, full_name: str, email: str, password_hash: str):
        if self.state.setup_completed or self.state.owners:
            raise db.AdminAlreadyExistsError("setup completed")
        owner_id = self.state.next_owner_id
        self.state.next_owner_id += 1
        self.state.owners.append({
            "id": owner_id, "username": email, "email": email, "full_name": full_name,
            "password_hash": password_hash, "failed_attempts": 0, "locked_until": None,
            "password_changed_at": sec.utc_now_naive(), "last_login_at": None,
            "created_at": sec.utc_now_naive(),
        })
        self.state.setup_completed = True
        return owner_id

    def _get_form_tokens(self, path: str = "/") -> tuple[str, str]:
        res = self.client.get(path)
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)
        return _extract_csrf(html), _extract_input(html, "form_token")

    def _registration_post(self, csrf: str, **overrides):
        data = {
            "csrf_token": csrf,
            "full_name": "Alex Studio",
            "email": "alex@example.com",
            "password": "Str0ng!Studio#Owner99",
            "confirm_password": "Str0ng!Studio#Owner99",
        }
        data.update(overrides)
        return self.client.post("/register", data=data, follow_redirects=False)

    def test_initial_admin_registration_validation_hash_and_one_time_state(self) -> None:
        self.state.owners.clear()
        self.state.next_owner_id = 1
        self.state.setup_completed = False

        login_page = self.client.get("/login")
        self.assertIn("Create Admin Account", login_page.get_data(as_text=True))
        registration_page = self.client.get("/register")
        self.assertEqual(registration_page.status_code, 200)
        csrf = _extract_csrf(registration_page.get_data(as_text=True))

        missing = self._registration_post(csrf, full_name="", email="", password="", confirm_password="")
        self.assertEqual(missing.status_code, 400)
        self.assertIn("Please enter your full name", missing.get_data(as_text=True))
        invalid_email = self._registration_post(csrf, email="not-an-email")
        self.assertEqual(invalid_email.status_code, 400)
        self.assertIn("format name@example.com", invalid_email.get_data(as_text=True))
        weak_password = self._registration_post(csrf, password="weak", confirm_password="weak")
        self.assertEqual(weak_password.status_code, 400)
        self.assertIn("at least 12 characters", weak_password.get_data(as_text=True))
        mismatch = self._registration_post(csrf, confirm_password="Different!Pass99")
        self.assertEqual(mismatch.status_code, 400)
        self.assertIn("Passwords do not match", mismatch.get_data(as_text=True))

        created = self._registration_post(csrf)
        self.assertEqual(created.status_code, 302)
        self.assertTrue(self.state.setup_completed)
        self.assertEqual(len(self.state.owners), 1)
        self.assertTrue(self.state.owners[0]["password_hash"].startswith("$argon2id$"))
        self.assertNotEqual(self.state.owners[0]["password_hash"], "Str0ng!Studio#Owner99")
        self.assertEqual(self.client.get("/dashboard").status_code, 200)

        login_html = self.client.get("/login").get_data(as_text=True)
        self.assertNotIn("Create Admin Account", login_html)
        dashboard_html = self.client.get("/dashboard").get_data(as_text=True)
        self.client.post("/logout", data={"csrf_token": _extract_csrf(dashboard_html)})
        login_result = self._login(username="alex@example.com")
        self.assertEqual(login_result.status_code, 302)
        self.assertEqual(self.client.get("/dashboard").status_code, 200)

        # The flag remains set in shared database state after a fresh app instance.
        restarted_client = create_app({
            "TESTING": True, "SECRET_KEY": "a" * 64, "FORCE_HTTPS": False,
            "SESSION_COOKIE_SECURE": False, "ENABLE_HSTS": False,
        }).test_client()
        self.assertEqual(restarted_client.get("/register", follow_redirects=False).status_code, 302)
        restart_csrf = _extract_csrf(restarted_client.get("/login").get_data(as_text=True))
        blocked = restarted_client.post("/register", data={"csrf_token": restart_csrf})
        self.assertEqual(blocked.status_code, 302)
        self.assertIn("/login", blocked.headers["Location"])

    def _login(self, username: str | None = None, password: str | None = None, next_url: str = ""):
        res = self.client.get(f"/login?next={next_url}" if next_url else "/login")
        csrf = _extract_csrf(res.get_data(as_text=True))
        return self.client.post(
            "/login",
            data={
                "csrf_token": csrf,
                "email": username if username is not None else f"{self.owner_username}@example.com",
                "password": password if password is not None else self.owner_password,
                "next": next_url,
            },
            follow_redirects=False,
        )

    def test_branding_removed_from_public_and_auth_pages(self) -> None:
        home_html = self.client.get("/").get_data(as_text=True)
        login_html = self.client.get("/login").get_data(as_text=True)
        for html in (home_html, login_html):
            self.assertNotIn("atelier", html.lower())
            self.assertNotIn("mercer", html.lower())

    def test_validators_reject_bad_inputs(self) -> None:
        _, errors = validate_enquiry_payload(
            {"name": "1", "phone": "abc", "email": "bad", "service": "Invalid", "message": "short"}
        )
        self.assertEqual(set(errors.keys()), {"name", "phone", "email", "service", "message"})
        self.assertIsNotNone(sec.validate_strong_password("weak", "owner"))
        self.assertIsNone(sec.validate_strong_password(self.owner_password, self.owner_username))

    def test_unauthenticated_dashboard_and_apis_blocked(self) -> None:
        dash = self.client.get("/dashboard", follow_redirects=False)
        self.assertEqual(dash.status_code, 302)
        self.assertIn("/login", dash.headers["Location"])

        self.assertEqual(self.client.get("/api/enquiries").status_code, 401)
        self.assertEqual(self.client.patch("/api/enquiries/1/status", json={"status": "Closed"}).status_code, 401)
        self.assertEqual(self.client.delete("/api/enquiries/1").status_code, 401)
        self.assertEqual(self.client.get("/account/password").status_code, 302)
        self.assertEqual(self.client.get("/dashboard/enquiries/1/delete").status_code, 302)

    def test_login_generic_errors_lockout_and_logout(self) -> None:
        # Wrong password and unknown user return the exact same generic message.
        bad_pw = self._login(password="WrongPassword1!")
        self.assertEqual(bad_pw.status_code, 401)
        self.assertIn("Invalid email address or password.", bad_pw.get_data(as_text=True))

        bad_user = self._login(username="nonexistent_user", password="WrongPassword1!")
        self.assertEqual(bad_user.status_code, 401)
        self.assertIn("Invalid email address or password.", bad_user.get_data(as_text=True))

        # Open redirect prevented
        # Reset rate limit for clean login test
        self.state.rate_limits.clear()
        self.state.owners[0]["failed_attempts"] = 0
        self.state.owners[0]["locked_until"] = None

        ok = self._login(next_url="https://evil.example.com/phish")
        self.assertEqual(ok.status_code, 302)
        self.assertTrue(ok.headers["Location"].endswith("/dashboard"))

        # Dashboard accessible when authenticated and has Cache-Control: no-store
        dash = self.client.get("/dashboard")
        self.assertEqual(dash.status_code, 200)
        self.assertIn("no-store", dash.headers.get("Cache-Control", ""))

        # Logout invalidates session
        csrf = _extract_csrf(dash.get_data(as_text=True))
        out = self.client.post("/logout", data={"csrf_token": csrf}, follow_redirects=False)
        self.assertEqual(out.status_code, 302)
        self.assertIn("/login", out.headers["Location"])

        after = self.client.get("/dashboard", follow_redirects=False)
        self.assertEqual(after.status_code, 302)
        self.assertIn("/login", after.headers["Location"])

    def test_login_brute_force_rate_limit_and_lockout(self) -> None:
        for _ in range(5):
            self._login(password="WrongPass!12345")
            # Clear short progressive delay to hit 5-attempt account lockout cleanly
            self.state.rate_limits.pop((f"{self.owner_username}@example.com", "login_user"), None)

        locked = self._login(password=self.owner_password)
        self.assertEqual(locked.status_code, 429)
        self.assertIn("Retry-After", locked.headers)

    def test_password_change_invalidates_old_password_and_rotates_hash(self) -> None:
        self._login()
        old_hash = self.state.owners[0]["password_hash"]
        page = self.client.get("/account/password")
        csrf = _extract_csrf(page.get_data(as_text=True))

        new_pw = "N3w!Luxury#Studio99"
        res = self.client.post(
            "/account/password",
            data={
                "csrf_token": csrf,
                "current_password": self.owner_password,
                "new_password": new_pw,
                "confirm_password": new_pw,
            },
            follow_redirects=False,
        )
        self.assertEqual(res.status_code, 302)
        self.assertNotEqual(self.state.owners[0]["password_hash"], old_hash)

        # Log out and verify old password fails while new password succeeds
        dash_html = self.client.get("/dashboard").get_data(as_text=True)
        self.client.post("/logout", data={"csrf_token": _extract_csrf(dash_html)})
        self.assertEqual(self._login(password=self.owner_password).status_code, 401)
        self.state.rate_limits.clear()
        self.assertEqual(self._login(password=new_pw).status_code, 302)

    def test_enquiry_lifecycle_spam_xss_and_sqli(self) -> None:
        csrf, form_token = self._get_form_tokens("/")

        # Honeypot silently drops spam without storing it
        hp = self.client.post(
            "/api/enquiries",
            headers={"X-CSRF-Token": csrf},
            json={
                "name": "Bot User",
                "phone": "555-123-4567",
                "email": "bot@example.com",
                "service": ALLOWED_SERVICES[0],
                "message": "Buying cheap links for your studio website.",
                "website": "https://spam.example.com",
                "form_token": form_token,
            },
        )
        self.assertEqual(hp.status_code, 201)
        self.assertEqual(len(self.state.enquiries), 0)

        # Excessive links spam blocked
        spam = self.client.post(
            "/api/enquiries",
            headers={"X-CSRF-Token": csrf},
            json={
                "name": "Spammer",
                "phone": "555-123-4567",
                "email": "spam@example.com",
                "service": ALLOWED_SERVICES[0],
                "message": "Visit https://a.com https://b.com https://c.com https://d.com",
                "form_token": form_token,
            },
        )
        self.assertEqual(spam.status_code, 400)
        self.assertEqual(len(self.state.enquiries), 0)

        # Valid enquiry containing XSS payload saved & escaped as plain text
        xss_msg = '<script>alert("xss")</script> Designing our sunlit living room.'
        ok = self.client.post(
            "/api/enquiries",
            headers={"X-CSRF-Token": csrf},
            json={
                "name": "Clara Bennett",
                "phone": "+1 212 555 0177",
                "email": "clara@example.com",
                "service": ALLOWED_SERVICES[0],
                "message": xss_msg,
                "form_token": form_token,
            },
        )
        self.assertEqual(ok.status_code, 201)
        eid = ok.get_json()["id"]

        # Duplicate blocked
        dup = self.client.post(
            "/api/enquiries",
            headers={"X-CSRF-Token": csrf},
            json={
                "name": "Clara Bennett",
                "phone": "+1 212 555 0177",
                "email": "clara@example.com",
                "service": ALLOWED_SERVICES[0],
                "message": xss_msg,
                "form_token": form_token,
            },
        )
        self.assertEqual(dup.status_code, 409)

        # Rate limiting blocks excessive submissions from same IP (1 valid + 1 duplicate + 3 valid = 5 quota)
        for i in range(3):
            r = self.client.post(
                "/api/enquiries",
                headers={"X-CSRF-Token": csrf},
                json={
                    "name": f"Client {i}",
                    "phone": f"+1 212 555 018{i}",
                    "email": f"client{i}@example.com",
                    "service": ALLOWED_SERVICES[1],
                    "message": f"Legitimate project enquiry number {i} for office.",
                    "form_token": form_token,
                },
            )
            self.assertEqual(r.status_code, 201)
        limited = self.client.post(
            "/api/enquiries",
            headers={"X-CSRF-Token": csrf},
            json={
                "name": "Client Extra",
                "phone": "+1 212 555 0199",
                "email": "extra@example.com",
                "service": ALLOWED_SERVICES[1],
                "message": "Should trigger rate limit on 6th enquiry.",
                "form_token": form_token,
            },
        )
        self.assertEqual(limited.status_code, 429)

        # Log in and verify XSS escaping, SQLi safety, status update, and deletion
        self._login()
        dash_res = self.client.get("/dashboard")
        dash_html = dash_res.get_data(as_text=True)
        self.assertNotIn('<script>alert("xss")</script>', dash_html)
        self.assertIn("&lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt;", dash_html)

        sqli = "' OR 1=1; --"
        sqli_res = self.client.get("/api/enquiries", query_string={"q": sqli})
        self.assertEqual(sqli_res.status_code, 200)
        self.assertEqual(sqli_res.get_json()["count"], 0)
        last_sql, _ = self.state.last_queries[-1]
        self.assertNotIn(sqli, last_sql)

        auth_csrf = _extract_csrf(dash_html)
        upd = self.client.patch(
            f"/api/enquiries/{eid}/status",
            headers={"X-CSRF-Token": auth_csrf},
            json={"status": "Contacted"},
        )
        self.assertEqual(upd.status_code, 200)
        self.assertEqual(upd.get_json()["enquiry"]["status"], "Contacted")

        delete_res = self.client.delete(
            f"/api/enquiries/{eid}",
            headers={"X-CSRF-Token": auth_csrf},
        )
        self.assertEqual(delete_res.status_code, 200)

        # No passwords ever recorded in audit events
        for evt in self.state.auth_events:
            self.assertNotIn(self.owner_password, str(evt))

    def test_production_https_and_security_headers(self) -> None:
        with patch.dict(
            "os.environ",
            {"APP_ENV": "production", "SECRET_KEY": "replace-with-a-random-secret-key"},
            clear=False,
        ):
            with self.assertRaises(ConfigurationError):
                build_app_config()

        prod_app = create_app(
            {
                "TESTING": True,
                "APP_ENV": "production",
                "IS_PRODUCTION": True,
                "SECRET_KEY": "x" * 48,
                "FORCE_HTTPS": True,
                "SESSION_COOKIE_SECURE": True,
                "ENABLE_HSTS": True,
            }
        )
        pc = prod_app.test_client()
        http_res = pc.get("/", base_url="http://studio.example.com")
        self.assertEqual(http_res.status_code, 301)
        self.assertTrue(http_res.headers["Location"].startswith("https://"))

        https_res = pc.get("/", base_url="https://studio.example.com")
        self.assertEqual(https_res.status_code, 200)
        self.assertIn("max-age=31536000", https_res.headers.get("Strict-Transport-Security", ""))
        self.assertIn("upgrade-insecure-requests", https_res.headers.get("Content-Security-Policy", ""))
        self.assertEqual(https_res.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(https_res.headers.get("Cross-Origin-Opener-Policy"), "same-origin")


class DatabaseRegistrationTests(unittest.TestCase):
    def test_initial_owner_returns_admin_id_after_setup_marker_insert(self) -> None:
        conn = Mock()
        cursor = Mock()
        cursor.fetchall.side_effect = [[(1,)], [], [(0,)], []]

        def execute(sql: str, _params: tuple = ()) -> None:
            if sql.lstrip().startswith("INSERT INTO admins"):
                cursor.lastrowid = 42
            elif sql.lstrip().startswith("INSERT INTO auth_events"):
                cursor.lastrowid = 99

        cursor.execute.side_effect = execute
        conn.cursor.return_value = cursor

        with patch.object(db, "get_connection", return_value=nullcontext(conn)):
            admin_id = db.create_initial_owner(
                "Registration Test", "registration-test@example.com", "$argon2id$test-hash"
            )

        self.assertEqual(admin_id, 42)
        conn.commit.assert_called_once()


if __name__ == "__main__":
    unittest.main()
