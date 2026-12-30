"""MySQL configuration and prepared-statement helpers for enquiries, admins, audit logs, and rate limits."""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import os
from typing import Any, Iterator

import mysql.connector
from mysql.connector import Error as MySQLError


class DatabaseError(Exception):
    """Raised when a database operation fails."""


class DuplicateEmailError(DatabaseError):
    """Raised when attempting to register an admin email that already exists."""


class AdminAlreadyExistsError(DatabaseError):
    """Raised when initial owner setup is attempted after an admin already exists."""


def is_admin_setup_completed() -> bool:
    """Read the persistent, one-way initial admin setup state."""
    with get_connection() as conn:
        cursor = conn.cursor(prepared=True)
        try:
            cursor.execute(
                "SELECT event_type FROM auth_events WHERE event_type = %s LIMIT 1",
                ("initial_admin_setup_completed",),
            )
            rows = cursor.fetchall()
            if rows:
                return True
            # Fail closed for databases that already have an owner but predate the
            # persistent setup marker. The marker is inserted on the first blocked attempt.
            cursor.execute("SELECT COUNT(*) FROM admins")
            admin_rows = cursor.fetchall()
            completed = bool(admin_rows and int(admin_rows[0][0]) > 0)
            if completed:
                cursor.execute(
                    "INSERT INTO auth_events (event_type, details) VALUES (%s, %s)",
                    ("initial_admin_setup_completed", "Existing admin account detected"),
                )
                conn.commit()
            return completed
        except MySQLError as exc:
            raise DatabaseError(f"Failed to read admin setup state ({exc.errno}).") from exc
        finally:
            cursor.close()


def _utc_now_naive() -> datetime:
    """Return current UTC timestamp as naive datetime matching MySQL DATETIME storage."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def get_db_config() -> dict[str, Any]:
    """Build MySQL connection configuration from environment variables with optional TLS."""
    port_raw = os.getenv("DB_PORT", "3306").strip()
    try:
        port = int(port_raw)
    except ValueError as exc:
        raise DatabaseError("DB_PORT must be a valid integer.") from exc

    cfg: dict[str, Any] = {
        "host": os.getenv("DB_HOST", "127.0.0.1").strip(),
        "port": port,
        "user": os.getenv("DB_USER", "").strip(),
        "password": os.getenv("DB_PASSWORD", ""),
        "database": os.getenv("DB_NAME", "interior_studio_enquiries").strip(),
        "charset": "utf8mb4",
        "collation": "utf8mb4_unicode_ci",
        "autocommit": False,
        "use_pure": True,
        "connection_timeout": 5,
    }

    if not cfg["user"]:
        raise DatabaseError("DB_USER environment variable is required.")

    ssl_mode = os.getenv("DB_SSL_MODE", "").strip().upper()
    ssl_ca = os.getenv("DB_SSL_CA", "").strip()
    ssl_cert = os.getenv("DB_SSL_CERT", "").strip()
    ssl_key = os.getenv("DB_SSL_KEY", "").strip()

    if ssl_mode == "DISABLED":
        cfg["ssl_disabled"] = True
    elif ssl_mode in {"REQUIRED", "VERIFY_CA", "VERIFY_IDENTITY"} or ssl_ca:
        cfg["ssl_disabled"] = False
        if ssl_ca:
            cfg["ssl_ca"] = ssl_ca
        if ssl_cert:
            cfg["ssl_cert"] = ssl_cert
        if ssl_key:
            cfg["ssl_key"] = ssl_key
        if ssl_mode in {"VERIFY_CA", "VERIFY_IDENTITY"}:
            cfg["ssl_verify_cert"] = True
        if ssl_mode == "VERIFY_IDENTITY":
            cfg["ssl_verify_identity"] = True

    return cfg


@contextmanager
def get_connection() -> Iterator[Any]:
    """Yield a managed MySQL connection and always close it cleanly."""
    conn = None
    try:
        conn = mysql.connector.connect(**get_db_config())
        yield conn
    except MySQLError as exc:
        raise DatabaseError(f"Database operation failed ({exc.errno}).") from exc
    finally:
        if conn is not None and conn.is_connected():
            conn.close()


def _decode_value(value: Any) -> Any:
    """Normalize MySQL prepared-statement values into standard Python types."""
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", errors="replace")
    return value


def _rows_to_dicts(cursor: Any, rows: list[tuple[Any, ...]]) -> list[dict[str, Any]]:
    """Map prepared-statement tuple rows to dicts using cursor metadata."""
    columns = [desc[0] for desc in cursor.description]
    return [
        {col: _decode_value(val) for col, val in zip(columns, row)}
        for row in rows
    ]


def _escape_like(term: str) -> str:
    """Escape LIKE wildcard characters so user searches match literally."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def format_enquiry_row(row: dict[str, Any]) -> dict[str, Any]:
    """Format a database enquiry row for templates and JSON responses."""
    created_at = row.get("created_at")
    if isinstance(created_at, datetime):
        created_iso = created_at.isoformat()
        created_display = created_at.strftime("%d %b %Y, %H:%M")
    else:
        created_str = str(created_at) if created_at is not None else ""
        created_iso = created_str
        created_display = created_str

    return {
        "id": int(row["id"]),
        "name": str(row.get("name", "")),
        "phone": str(row.get("phone", "")),
        "email": str(row.get("email", "")),
        "service": str(row.get("service", "")),
        "message": str(row.get("message", "")),
        "status": str(row.get("status", "New")),
        "created_at": created_iso,
        "created_display": created_display,
    }


def _format_admin_summary(row: dict[str, Any]) -> dict[str, Any]:
    """Format admin access request row for dashboard rendering (never includes password_hash)."""
    created_at = row.get("created_at")
    reviewed_at = row.get("reviewed_at")
    return {
        "id": int(row["id"]),
        "full_name": str(row.get("full_name", "")),
        "email": str(row.get("email", "")),
        "role": str(row.get("role", "admin")),
        "approval_status": str(row.get("approval_status", "pending")),
        "created_display": created_at.strftime("%d %b %Y, %H:%M") if isinstance(created_at, datetime) else str(created_at or ""),
        "reviewed_display": reviewed_at.strftime("%d %b %Y, %H:%M") if isinstance(reviewed_at, datetime) else "",
    }


# ----------------------------------------------------------------------
# Enquiry Operations
# ----------------------------------------------------------------------

def create_enquiry(
    name: str,
    phone: str,
    email: str,
    service: str,
    message: str,
) -> int:
    """Insert a new enquiry with default status 'New' using a prepared statement."""
    sql = """
        INSERT INTO enquiries (name, phone, email, service, message, status)
        VALUES (%s, %s, %s, %s, %s, 'New')
    """
    with get_connection() as conn:
        cursor = conn.cursor(prepared=True)
        try:
            cursor.execute(sql, (name, phone, email, service, message))
            conn.commit()
            return int(cursor.lastrowid)
        except MySQLError as exc:
            conn.rollback()
            raise DatabaseError(f"Failed to save enquiry ({exc.errno}).") from exc
        finally:
            cursor.close()


def has_recent_duplicate_enquiry(email: str, message: str, minutes: int = 10) -> bool:
    """Check whether the same email and message were submitted very recently."""
    cutoff = _utc_now_naive() - timedelta(minutes=minutes)
    sql = """
        SELECT id
        FROM enquiries
        WHERE email = %s AND message = %s AND created_at >= %s
        LIMIT 1
    """
    with get_connection() as conn:
        cursor = conn.cursor(prepared=True)
        try:
            cursor.execute(sql, (email, message, cutoff))
            return bool(cursor.fetchall())
        except MySQLError as exc:
            raise DatabaseError(f"Failed to check duplicate enquiry ({exc.errno}).") from exc
        finally:
            cursor.close()


def fetch_enquiries(
    search: str = "",
    status: str = "",
) -> list[dict[str, Any]]:
    """Retrieve enquiries newest-first with optional search and status filters."""
    conditions: list[str] = []
    params: list[str] = []

    if search:
        like_pattern = f"%{_escape_like(search)}%"
        conditions.append("(name LIKE %s ESCAPE '\\\\' OR phone LIKE %s ESCAPE '\\\\')")
        params.extend([like_pattern, like_pattern])

    if status:
        conditions.append("status = %s")
        params.append(status)

    where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    sql = f"""
        SELECT id, name, phone, email, service, message, status, created_at
        FROM enquiries
        {where_clause}
        ORDER BY created_at DESC, id DESC
    """

    with get_connection() as conn:
        cursor = conn.cursor(prepared=True)
        try:
            cursor.execute(sql, tuple(params))
            rows = cursor.fetchall()
            return [format_enquiry_row(r) for r in _rows_to_dicts(cursor, rows)]
        except MySQLError as exc:
            raise DatabaseError(f"Failed to load enquiries ({exc.errno}).") from exc
        finally:
            cursor.close()


def fetch_enquiry_by_id(enquiry_id: int) -> dict[str, Any] | None:
    """Retrieve a single enquiry by primary key using a prepared statement."""
    sql = """
        SELECT id, name, phone, email, service, message, status, created_at
        FROM enquiries
        WHERE id = %s
    """
    with get_connection() as conn:
        cursor = conn.cursor(prepared=True)
        try:
            cursor.execute(sql, (enquiry_id,))
            rows = cursor.fetchall()
            if not rows:
                return None
            return format_enquiry_row(_rows_to_dicts(cursor, rows)[0])
        except MySQLError as exc:
            raise DatabaseError(f"Failed to retrieve enquiry ({exc.errno}).") from exc
        finally:
            cursor.close()


def update_enquiry_status(enquiry_id: int, status: str) -> dict[str, Any] | None:
    """Update an enquiry's status and return the updated row, or None if not found."""
    update_sql = "UPDATE enquiries SET status = %s WHERE id = %s"
    select_sql = """
        SELECT id, name, phone, email, service, message, status, created_at
        FROM enquiries
        WHERE id = %s
    """
    with get_connection() as conn:
        cursor = conn.cursor(prepared=True)
        try:
            cursor.execute(update_sql, (status, enquiry_id))
            updated_rows = cursor.rowcount
            cursor.execute(select_sql, (enquiry_id,))
            rows = cursor.fetchall()
            if not rows and updated_rows == 0:
                conn.rollback()
                return None
            conn.commit()
            return format_enquiry_row(_rows_to_dicts(cursor, rows)[0])
        except MySQLError as exc:
            conn.rollback()
            raise DatabaseError(f"Failed to update enquiry status ({exc.errno}).") from exc
        finally:
            cursor.close()


def delete_enquiry(enquiry_id: int) -> bool:
    """Permanently delete an enquiry by ID. Returns True if a row was deleted."""
    sql = "DELETE FROM enquiries WHERE id = %s"
    with get_connection() as conn:
        cursor = conn.cursor(prepared=True)
        try:
            cursor.execute(sql, (enquiry_id,))
            deleted = cursor.rowcount > 0
            conn.commit()
            return deleted
        except MySQLError as exc:
            conn.rollback()
            raise DatabaseError(f"Failed to delete enquiry ({exc.errno}).") from exc
        finally:
            cursor.close()


# ----------------------------------------------------------------------
# Admin Authentication & Approval Operations
# ----------------------------------------------------------------------

def count_admins() -> int:
    """Return total number of rows in the admins table."""
    with get_connection() as conn:
        cursor = conn.cursor(prepared=True)
        try:
            cursor.execute("SELECT COUNT(*) FROM admins")
            rows = cursor.fetchall()
            return int(rows[0][0]) if rows else 0
        except MySQLError as exc:
            raise DatabaseError(f"Failed to count admin accounts ({exc.errno}).") from exc
        finally:
            cursor.close()


def has_any_admin() -> bool:
    """Return True if at least one admin/owner account exists."""
    return count_admins() > 0


def get_admin_by_email(email: str) -> dict[str, Any] | None:
    """Fetch an admin account by normalized email address."""
    sql = """
        SELECT id, full_name, email, password_hash, role, approval_status,
               failed_attempts, locked_until, password_changed_at, last_login_at, created_at
        FROM admins
        WHERE email = %s
    """
    with get_connection() as conn:
        cursor = conn.cursor(prepared=True)
        try:
            cursor.execute(sql, (email.strip().lower(),))
            rows = cursor.fetchall()
            if not rows:
                return None
            return _rows_to_dicts(cursor, rows)[0]
        except MySQLError as exc:
            raise DatabaseError(f"Failed to retrieve admin ({exc.errno}).") from exc
        finally:
            cursor.close()


def get_admin_by_id(admin_id: int) -> dict[str, Any] | None:
    """Fetch an admin account by primary key."""
    sql = """
        SELECT id, full_name, email, password_hash, role, approval_status,
               failed_attempts, locked_until, password_changed_at, last_login_at, created_at
        FROM admins
        WHERE id = %s
    """
    with get_connection() as conn:
        cursor = conn.cursor(prepared=True)
        try:
            cursor.execute(sql, (admin_id,))
            rows = cursor.fetchall()
            if not rows:
                return None
            return _rows_to_dicts(cursor, rows)[0]
        except MySQLError as exc:
            raise DatabaseError(f"Failed to retrieve admin ({exc.errno}).") from exc
        finally:
            cursor.close()


def create_initial_owner(full_name: str, email: str, password_hash: str) -> int:
    """Atomically create the very first owner/admin account only when none exist.

    Uses a persistent setup flag and MySQL advisory lock so concurrent requests cannot
    both register as the owner. The flag is never cleared by account deletion.
    """
    now = _utc_now_naive()
    normalized_email = email.strip().lower()
    with get_connection() as conn:
        cursor = conn.cursor(prepared=True)
        lock_acquired = False
        try:
            cursor.execute("SELECT GET_LOCK(%s, %s)", ("initial_admin_setup", 5))
            lock_rows = cursor.fetchall()
            lock_acquired = bool(lock_rows and lock_rows[0][0] == 1)
            if not lock_acquired:
                raise DatabaseError("Could not acquire setup lock. Please try again.")

            cursor.execute(
                "SELECT event_type FROM auth_events WHERE event_type = %s LIMIT 1",
                ("initial_admin_setup_completed",),
            )
            setup_rows = cursor.fetchall()
            if setup_rows:
                conn.rollback()
                raise AdminAlreadyExistsError("An admin account already exists.")

            cursor.execute("SELECT COUNT(*) FROM admins")
            count_rows = cursor.fetchall()
            if count_rows and int(count_rows[0][0]) > 0:
                cursor.execute(
                    "INSERT INTO auth_events (event_type, details) VALUES (%s, %s)",
                    ("initial_admin_setup_completed", "Existing admin account detected"),
                )
                conn.commit()
                raise AdminAlreadyExistsError("An admin account already exists.")

            sql = """
                INSERT INTO admins (full_name, email, password_hash, role, approval_status, password_changed_at)
                VALUES (%s, %s, %s, 'owner', 'approved', %s)
            """
            cursor.execute(sql, (full_name.strip(), normalized_email, password_hash, now))
            admin_id = int(cursor.lastrowid)
            cursor.execute(
                "INSERT INTO auth_events (event_type, details) VALUES (%s, %s)",
                ("initial_admin_setup_completed", "Initial admin account created"),
            )
            conn.commit()
            return admin_id
        except MySQLError as exc:
            conn.rollback()
            if exc.errno == 1062:
                raise DuplicateEmailError("An account with that email address already exists.") from exc
            raise DatabaseError(f"Failed to create owner account ({exc.errno}).") from exc
        finally:
            if lock_acquired:
                try:
                    cursor.execute("SELECT RELEASE_LOCK(%s)", ("initial_admin_setup",))
                    cursor.fetchall()
                except MySQLError:
                    pass
            cursor.close()


def create_admin_access_request(full_name: str, email: str, password_hash: str) -> int:
    """Create a pending admin access request requiring explicit owner approval to sign in."""
    now = _utc_now_naive()
    normalized_email = email.strip().lower()
    sql = """
        INSERT INTO admins (full_name, email, password_hash, role, approval_status, password_changed_at)
        VALUES (%s, %s, %s, 'admin', 'pending', %s)
    """
    with get_connection() as conn:
        cursor = conn.cursor(prepared=True)
        try:
            cursor.execute(sql, (full_name.strip(), normalized_email, password_hash, now))
            conn.commit()
            return int(cursor.lastrowid)
        except MySQLError as exc:
            conn.rollback()
            if exc.errno == 1062:
                raise DuplicateEmailError("An account or request with that email address already exists.") from exc
            raise DatabaseError(f"Failed to submit access request ({exc.errno}).") from exc
        finally:
            cursor.close()


def fetch_admin_access_requests() -> list[dict[str, Any]]:
    """Return non-owner admin accounts/requests ordered with pending first, newest first."""
    sql = """
        SELECT id, full_name, email, role, approval_status, created_at, reviewed_at
        FROM admins
        WHERE role = 'admin'
        ORDER BY FIELD(approval_status, 'pending', 'approved', 'rejected'), created_at DESC, id DESC
    """
    with get_connection() as conn:
        cursor = conn.cursor(prepared=True)
        try:
            cursor.execute(sql)
            rows = cursor.fetchall()
            return [_format_admin_summary(r) for r in _rows_to_dicts(cursor, rows)]
        except MySQLError as exc:
            raise DatabaseError(f"Failed to load access requests ({exc.errno}).") from exc
        finally:
            cursor.close()


def review_admin_request(
    target_admin_id: int,
    decision: str,
    reviewer_id: int,
) -> dict[str, Any] | None:
    """Approve or reject a secondary admin access request (never modifies the primary owner)."""
    if decision not in {"approved", "rejected"}:
        raise ValueError("Decision must be 'approved' or 'rejected'.")

    now = _utc_now_naive()
    with get_connection() as conn:
        cursor = conn.cursor(prepared=True)
        try:
            cursor.execute(
                """
                UPDATE admins
                SET approval_status = %s, reviewed_by = %s, reviewed_at = %s
                WHERE id = %s AND role = 'admin'
                """,
                (decision, reviewer_id, now, target_admin_id),
            )
            cursor.execute(
                """
                SELECT id, full_name, email, role, approval_status, created_at, reviewed_at
                FROM admins
                WHERE id = %s AND role = 'admin'
                """,
                (target_admin_id,),
            )
            rows = cursor.fetchall()
            if not rows:
                conn.rollback()
                return None
            conn.commit()
            return _format_admin_summary(_rows_to_dicts(cursor, rows)[0])
        except MySQLError as exc:
            conn.rollback()
            raise DatabaseError(f"Failed to update access request ({exc.errno}).") from exc
        finally:
            cursor.close()


def record_admin_login_success(admin_id: int, rehashed_password: str | None = None) -> None:
    """Reset failed attempts and update last login timestamp (and optional rehash)."""
    now = _utc_now_naive()
    with get_connection() as conn:
        cursor = conn.cursor(prepared=True)
        try:
            if rehashed_password:
                cursor.execute(
                    """
                    UPDATE admins
                    SET failed_attempts = 0, locked_until = NULL,
                        last_login_at = %s, password_hash = %s
                    WHERE id = %s
                    """,
                    (now, rehashed_password, admin_id),
                )
            else:
                cursor.execute(
                    """
                    UPDATE admins
                    SET failed_attempts = 0, locked_until = NULL, last_login_at = %s
                    WHERE id = %s
                    """,
                    (now, admin_id),
                )
            conn.commit()
        except MySQLError as exc:
            conn.rollback()
            raise DatabaseError(f"Failed to record login success ({exc.errno}).") from exc
        finally:
            cursor.close()


def record_admin_login_failure(
    admin_id: int,
    max_attempts: int = 5,
    lockout_minutes: int = 15,
) -> tuple[int, datetime | None]:
    """Increment failed login attempts and apply temporary lockout if threshold reached."""
    now = _utc_now_naive()
    with get_connection() as conn:
        cursor = conn.cursor(prepared=True)
        try:
            cursor.execute(
                "SELECT failed_attempts, locked_until FROM admins WHERE id = %s",
                (admin_id,),
            )
            rows = cursor.fetchall()
            if not rows:
                return 0, None
            row = _rows_to_dicts(cursor, rows)[0]
            attempts = int(row.get("failed_attempts") or 0) + 1
            locked_until = now + timedelta(minutes=lockout_minutes) if attempts >= max_attempts else None
            cursor.execute(
                "UPDATE admins SET failed_attempts = %s, locked_until = %s WHERE id = %s",
                (attempts, locked_until, admin_id),
            )
            conn.commit()
            return attempts, locked_until
        except MySQLError as exc:
            conn.rollback()
            raise DatabaseError(f"Failed to record login failure ({exc.errno}).") from exc
        finally:
            cursor.close()


def update_admin_password(admin_id: int, password_hash: str) -> datetime:
    """Update admin password hash, clear lockout, and bump password_changed_at."""
    now = _utc_now_naive()
    sql = """
        UPDATE admins
        SET password_hash = %s, password_changed_at = %s,
            failed_attempts = 0, locked_until = NULL
        WHERE id = %s
    """
    with get_connection() as conn:
        cursor = conn.cursor(prepared=True)
        try:
            cursor.execute(sql, (password_hash, now, admin_id))
            conn.commit()
            return now
        except MySQLError as exc:
            conn.rollback()
            raise DatabaseError(f"Failed to update password ({exc.errno}).") from exc
        finally:
            cursor.close()


# ----------------------------------------------------------------------
# Audit Logging & Persistent Rate Limiting
# ----------------------------------------------------------------------

def log_auth_event(
    event_type: str,
    username_attempted: str | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
    details: str | None = None,
) -> None:
    """Persist a redacted security/authentication audit event."""
    sql = """
        INSERT INTO auth_events (event_type, username_attempted, ip_address, user_agent, details)
        VALUES (%s, %s, %s, %s, %s)
    """
    with get_connection() as conn:
        cursor = conn.cursor(prepared=True)
        try:
            cursor.execute(
                sql,
                (
                    event_type[:50],
                    username_attempted[:254] if username_attempted else None,
                    ip_address[:45] if ip_address else None,
                    user_agent[:255] if user_agent else None,
                    details[:255] if details else None,
                ),
            )
            conn.commit()
        except MySQLError:
            conn.rollback()
        finally:
            cursor.close()


def get_rate_limit_state(bucket_key: str, action: str) -> dict[str, Any] | None:
    """Read current rate-limit row for (bucket_key, action)."""
    sql = """
        SELECT bucket_key, action, attempts, first_attempt_at, last_attempt_at, blocked_until
        FROM rate_limits
        WHERE bucket_key = %s AND action = %s
    """
    with get_connection() as conn:
        cursor = conn.cursor(prepared=True)
        try:
            cursor.execute(sql, (bucket_key[:128], action[:40]))
            rows = cursor.fetchall()
            if not rows:
                return None
            return _rows_to_dicts(cursor, rows)[0]
        except MySQLError as exc:
            raise DatabaseError(f"Failed to read rate limit ({exc.errno}).") from exc
        finally:
            cursor.close()


def record_rate_limit_attempt(
    bucket_key: str,
    action: str,
    window_seconds: int,
    max_attempts: int,
    block_seconds: int,
    progressive_delay_after: int = 0,
) -> tuple[int, datetime | None]:
    """Increment a sliding-window rate-limit counter and return (attempts, blocked_until)."""
    now = _utc_now_naive()
    key = bucket_key[:128]
    act = action[:40]

    with get_connection() as conn:
        cursor = conn.cursor(prepared=True)
        try:
            cursor.execute(
                """
                SELECT attempts, first_attempt_at, blocked_until
                FROM rate_limits
                WHERE bucket_key = %s AND action = %s
                """,
                (key, act),
            )
            rows = cursor.fetchall()

            if not rows:
                attempts = 1
                first_attempt = now
                blocked_until = now + timedelta(seconds=block_seconds) if attempts >= max_attempts else None
                cursor.execute(
                    """
                    INSERT INTO rate_limits (bucket_key, action, attempts, first_attempt_at, last_attempt_at, blocked_until)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (key, act, attempts, first_attempt, now, blocked_until),
                )
                conn.commit()
                return attempts, blocked_until

            row = _rows_to_dicts(cursor, rows)[0]
            first_attempt = row["first_attempt_at"]
            if (now - first_attempt).total_seconds() > window_seconds:
                attempts = 1
                first_attempt = now
                blocked_until = None
            else:
                attempts = int(row["attempts"]) + 1
                blocked_until = row.get("blocked_until")

            if attempts >= max_attempts:
                blocked_until = now + timedelta(seconds=block_seconds)
            elif progressive_delay_after and attempts >= progressive_delay_after:
                delay_secs = min(30, 2 ** (attempts - progressive_delay_after + 1))
                candidate = now + timedelta(seconds=delay_secs)
                if blocked_until is None or candidate > blocked_until:
                    blocked_until = candidate

            cursor.execute(
                """
                UPDATE rate_limits
                SET attempts = %s, first_attempt_at = %s, last_attempt_at = %s, blocked_until = %s
                WHERE bucket_key = %s AND action = %s
                """,
                (attempts, first_attempt, now, blocked_until, key, act),
            )
            conn.commit()
            return attempts, blocked_until
        except MySQLError as exc:
            conn.rollback()
            raise DatabaseError(f"Failed to update rate limit ({exc.errno}).") from exc
        finally:
            cursor.close()


def reset_rate_limit(bucket_key: str, action: str) -> None:
    """Clear rate-limit state for (bucket_key, action)."""
    with get_connection() as conn:
        cursor = conn.cursor(prepared=True)
        try:
            cursor.execute(
                "DELETE FROM rate_limits WHERE bucket_key = %s AND action = %s",
                (bucket_key[:128], action[:40]),
            )
            conn.commit()
        except MySQLError:
            conn.rollback()
        finally:
            cursor.close()


def purge_expired_rate_limits(older_than_hours: int = 24) -> int:
    """Delete stale rate-limit records older than the retention window."""
    cutoff = _utc_now_naive() - timedelta(hours=older_than_hours)
    with get_connection() as conn:
        cursor = conn.cursor(prepared=True)
        try:
            cursor.execute(
                """
                DELETE FROM rate_limits
                WHERE last_attempt_at < %s
                  AND (blocked_until IS NULL OR blocked_until < %s)
                """,
                (cutoff, _utc_now_naive()),
            )
            deleted = cursor.rowcount
            conn.commit()
            return int(deleted)
        except MySQLError as exc:
            conn.rollback()
            raise DatabaseError(f"Failed to purge rate limits ({exc.errno}).") from exc
        finally:
            cursor.close()
