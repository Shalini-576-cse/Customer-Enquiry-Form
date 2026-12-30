"""Security utilities: Argon2id hashing, password policy, CSRF, rate limiting, spam checks, and audit logging."""

from __future__ import annotations

from datetime import datetime, timezone
import hmac
import logging
from pathlib import Path
import re
import secrets
from urllib.parse import urlsplit

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from flask import current_app, request, session
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from config import database as db


# OWASP-aligned Argon2id parameters.
_PASSWORD_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,  # 64 MiB
    parallelism=2,
    hash_len=32,
    salt_len=16,
)

# Precomputed dummy hash so missing usernames still execute Argon2id verification.
_DUMMY_HASH = _PASSWORD_HASHER.hash(secrets.token_urlsafe(32))

_COMMON_WEAK_PASSWORDS = {
    "password",
    "password123!",
    "admin123456!",
    "qwerty123456!",
    "welcome12345!",
    "letmein12345!",
    "changeme123!",
    "interior123!",
}

_URL_RE = re.compile(r"https?://|www\.", re.IGNORECASE)
_SECURITY_LOG_INITIALIZED = False


def get_security_logger() -> logging.Logger:
    """Return a dedicated redacted security logger writing to logs/security.log."""
    global _SECURITY_LOG_INITIALIZED
    logger = logging.getLogger("studio.security")
    if not _SECURITY_LOG_INITIALIZED:
        log_dir = Path("logs")
        log_dir.mkdir(exist_ok=True)
        handler = logging.FileHandler(log_dir / "security.log", encoding="utf-8")
        formatter = logging.Formatter(
            "%(asctime)s [%(levelname)s] %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%SZ",
        )
        handler.setFormatter(formatter)
        logger.setLevel(logging.INFO)
        logger.addHandler(handler)
        logger.propagate = False
        _SECURITY_LOG_INITIALIZED = True
    return logger


def utc_now_naive() -> datetime:
    """Return naive UTC datetime consistent with database timestamps."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


# ----------------------------------------------------------------------
# Password Hashing & Policy
# ----------------------------------------------------------------------

def hash_password(plain_password: str) -> str:
    """Hash a password with Argon2id."""
    return _PASSWORD_HASHER.hash(plain_password)


def verify_password(password_hash: str, plain_password: str) -> tuple[bool, str | None]:
    """Verify a password against an Argon2id hash.

    Returns (is_valid, optional_rehashed_password).
    """
    try:
        valid = _PASSWORD_HASHER.verify(password_hash, plain_password)
        if not valid:
            return False, None
        new_hash = None
        if _PASSWORD_HASHER.check_needs_rehash(password_hash):
            new_hash = _PASSWORD_HASHER.hash(plain_password)
        return True, new_hash
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False, None


def verify_dummy_password(plain_password: str) -> None:
    """Perform a constant-cost Argon2id check when username does not exist."""
    try:
        _PASSWORD_HASHER.verify(_DUMMY_HASH, plain_password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        pass


def validate_strong_password(password: str, username: str = "") -> str | None:
    """Validate owner password strength. Returns error message or None if acceptable."""
    if not password:
        return "Password is required."
    if len(password) < 12:
        return "Password must be at least 12 characters long."
    if len(password) > 128:
        return "Password must be 128 characters or fewer."
    if not any(ch.isupper() for ch in password):
        return "Password must include at least one uppercase letter."
    if not any(ch.islower() for ch in password):
        return "Password must include at least one lowercase letter."
    if not any(ch.isdigit() for ch in password):
        return "Password must include at least one number."
    if not any(not ch.isalnum() and not ch.isspace() for ch in password):
        return "Password must include at least one special character (for example !, @, #, $)."
    if username and username.strip().lower() in password.lower():
        return "Password must not contain your username."
    if password.strip().lower() in _COMMON_WEAK_PASSWORDS:
        return "This password is too common. Please choose a stronger password."
    return None


# ----------------------------------------------------------------------
# CSRF & Form Timing Tokens
# ----------------------------------------------------------------------

def get_or_create_csrf_token() -> str:
    """Return the session-scoped CSRF token, creating one if absent."""
    token = session.get("csrf_token")
    if not isinstance(token, str) or not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def is_valid_csrf_token(submitted_token: str | None) -> bool:
    """Constant-time validation of the submitted CSRF token."""
    expected = session.get("csrf_token")
    if not isinstance(expected, str) or not expected:
        return False
    if not isinstance(submitted_token, str) or not submitted_token:
        return False
    return hmac.compare_digest(expected, submitted_token)


def extract_csrf_token() -> str | None:
    """Read CSRF token from request header or submitted form body."""
    header_token = request.headers.get("X-CSRF-Token")
    if header_token:
        return header_token.strip()
    form_token = request.form.get("csrf_token")
    if form_token:
        return form_token.strip()
    return None


def _timing_serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt="enquiry-form-timing")


def generate_form_token() -> str:
    """Generate a signed timestamp token to detect instant automated form bots."""
    return _timing_serializer().dumps({"issued": True})


def verify_form_token(token: str | None, min_seconds: int = 2, max_seconds: int = 86400) -> bool:
    """Verify the form timing token is authentic and not submitted unrealistically fast."""
    if not token or not isinstance(token, str):
        return False
    try:
        # First confirm signature & max age
        _timing_serializer().loads(token, max_age=max_seconds)
        if min_seconds <= 0:
            return True
        # Inspect age via unsign timestamp returned by loads(..., return_timestamp=True)
        _, issued_at = _timing_serializer().loads(token, max_age=max_seconds, return_timestamp=True)
        if issued_at.tzinfo is not None:
            age = (datetime.now(timezone.utc) - issued_at).total_seconds()
        else:
            age = (utc_now_naive() - issued_at).total_seconds()
        return age >= min_seconds
    except (BadSignature, SignatureExpired):
        return False


# ----------------------------------------------------------------------
# Request Context, Safe Redirects & Audit Logging
# ----------------------------------------------------------------------

def get_client_ip() -> str:
    """Return client IP address (ProxyFix updates remote_addr when TRUST_PROXY_COUNT > 0)."""
    return (request.remote_addr or "unknown").strip()[:45]


def get_user_agent() -> str:
    return (request.headers.get("User-Agent") or "").strip()[:255]


def is_safe_redirect_url(target: str | None) -> bool:
    """Ensure a redirect target is a relative local path (prevents Open Redirect)."""
    if not target or not isinstance(target, str):
        return False
    if not target.startswith("/") or target.startswith("//"):
        return False
    if "\\" in target:
        return False
    parsed = urlsplit(target)
    return not parsed.scheme and not parsed.netloc


def record_security_event(
    event_type: str,
    username_attempted: str | None = None,
    details: str | None = None,
) -> None:
    """Log suspicious/authentication events to both security.log and MySQL auth_events."""
    ip_addr = get_client_ip()
    user_agent = get_user_agent()

    get_security_logger().info(
        "event=%s ip=%s user=%s details=%s",
        event_type,
        ip_addr,
        (username_attempted or "-").replace("\n", " ").replace("\r", " "),
        (details or "-").replace("\n", " ").replace("\r", " "),
    )
    try:
        db.log_auth_event(
            event_type=event_type,
            username_attempted=username_attempted,
            ip_address=ip_addr,
            user_agent=user_agent,
            details=details,
        )
    except db.DatabaseError:
        pass


# ----------------------------------------------------------------------
# Rate Limiting & Spam Detection
# ----------------------------------------------------------------------

def seconds_until_unblocked(bucket_key: str, action: str) -> int:
    """Return remaining cooldown seconds if bucket is currently blocked, else 0."""
    state = db.get_rate_limit_state(bucket_key, action)
    if not state or not state.get("blocked_until"):
        return 0
    remaining = (state["blocked_until"] - utc_now_naive()).total_seconds()
    return int(remaining) + 1 if remaining > 0 else 0


def check_login_rate_limit(ip_address: str, username: str) -> int:
    """Check whether either IP or username is temporarily delayed/blocked for login."""
    ip_wait = seconds_until_unblocked(ip_address, "login_ip")
    user_wait = seconds_until_unblocked(username, "login_user") if username else 0
    return max(ip_wait, user_wait)


def record_failed_login_limit(ip_address: str, username: str) -> int:
    """Record a failed login against IP & username buckets with progressive delay."""
    window_secs = current_app.config["LOGIN_WINDOW_MINUTES"] * 60
    block_secs = current_app.config["LOGIN_LOCKOUT_MINUTES"] * 60
    max_user = current_app.config["LOGIN_MAX_ATTEMPTS_USER"]
    max_ip = current_app.config["LOGIN_MAX_ATTEMPTS_IP"]

    _, ip_blocked = db.record_rate_limit_attempt(
        bucket_key=ip_address,
        action="login_ip",
        window_seconds=window_secs,
        max_attempts=max_ip,
        block_seconds=block_secs,
        progressive_delay_after=5,
    )
    user_blocked = None
    if username:
        _, user_blocked = db.record_rate_limit_attempt(
            bucket_key=username,
            action="login_user",
            window_seconds=window_secs,
            max_attempts=max_user,
            block_seconds=block_secs,
            progressive_delay_after=3,
        )

    now = utc_now_naive()
    waits = []
    for ts in (ip_blocked, user_blocked):
        if ts and ts > now:
            waits.append(int((ts - now).total_seconds()) + 1)
    return max(waits, default=0)


def check_and_record_enquiry_rate_limit(ip_address: str) -> int:
    """Check and consume enquiry submission quota for an IP address.

    Returns 0 if allowed, or Retry-After seconds if rate-limited.
    """
    short_wait = seconds_until_unblocked(ip_address, "enquiry_ip_15m")
    hour_wait = seconds_until_unblocked(ip_address, "enquiry_ip_1h")
    if short_wait > 0 or hour_wait > 0:
        return max(short_wait, hour_wait)

    max_15m = current_app.config["ENQUIRY_MAX_PER_15M"]
    max_hour = current_app.config["ENQUIRY_MAX_PER_HOUR"]

    attempts_15m, blocked_15m = db.record_rate_limit_attempt(
        bucket_key=ip_address,
        action="enquiry_ip_15m",
        window_seconds=15 * 60,
        max_attempts=max_15m + 1,
        block_seconds=15 * 60,
    )
    attempts_1h, blocked_1h = db.record_rate_limit_attempt(
        bucket_key=ip_address,
        action="enquiry_ip_1h",
        window_seconds=60 * 60,
        max_attempts=max_hour + 1,
        block_seconds=60 * 60,
    )

    now = utc_now_naive()
    if attempts_15m > max_15m and blocked_15m:
        return max(1, int((blocked_15m - now).total_seconds()) + 1)
    if attempts_1h > max_hour and blocked_1h:
        return max(1, int((blocked_1h - now).total_seconds()) + 1)
    return 0


def is_spam_message(message: str) -> bool:
    """Lightweight heuristic detection for obvious automated link-spam messages."""
    url_count = len(_URL_RE.findall(message))
    if url_count > 3:
        return True
    # Reject messages made mostly of repeated identical characters.
    stripped = "".join(message.split())
    if len(stripped) >= 20 and len(set(stripped)) <= 2:
        return True
    return False
