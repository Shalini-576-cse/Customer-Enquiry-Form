"""Environment-aware application configuration separating dev HTTP and prod HTTPS."""

from __future__ import annotations

from datetime import timedelta
import os
import secrets


_PLACEHOLDER_SECRETS = {
    "",
    "replace-with-a-random-secret-key",
    "change-me",
    "dev",
    "secret",
}


class ConfigurationError(Exception):
    """Raised when required production security configuration is missing or weak."""


def _as_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _as_int(raw: str | None, default: int) -> int:
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw.strip())
    except ValueError as exc:
        raise ConfigurationError(f"Expected integer configuration value, got {raw!r}.") from exc


def build_app_config() -> dict:
    """Construct Flask configuration dict based on APP_ENV."""
    app_env = os.getenv("APP_ENV", "development").strip().lower()
    is_production = app_env == "production"

    secret_key = os.getenv("SECRET_KEY", "").strip()
    if is_production:
        if secret_key.lower() in _PLACEHOLDER_SECRETS or len(secret_key) < 32:
            raise ConfigurationError(
                "In production (APP_ENV=production), SECRET_KEY must be set to a unique "
                "random value of at least 32 characters."
            )
    elif not secret_key:
        # Local development fallback so dev starts cleanly if .env is not yet loaded.
        secret_key = secrets.token_hex(32)

    # Debug mode is strictly forbidden in production regardless of FLASK_DEBUG.
    debug_enabled = False if is_production else _as_bool(os.getenv("FLASK_DEBUG"), default=False)

    # Secure cookies and HTTPS enforcement are enabled in production by default.
    force_https = _as_bool(os.getenv("FORCE_HTTPS"), default=is_production)
    session_cookie_secure = _as_bool(
        os.getenv("SESSION_COOKIE_SECURE"),
        default=is_production,
    )
    enable_hsts = _as_bool(os.getenv("ENABLE_HSTS"), default=False) and is_production

    # Session lifetime defaults: 8 hours absolute, 30 minutes idle.
    session_hours = max(1, _as_int(os.getenv("SESSION_LIFETIME_HOURS"), 8))
    idle_minutes = max(5, _as_int(os.getenv("SESSION_IDLE_MINUTES"), 30))

    # Reverse proxy trust count (e.g. 1 behind nginx/Caddy in production).
    trust_proxy_count = max(0, _as_int(os.getenv("TRUST_PROXY_COUNT"), 0))

    return {
        "APP_ENV": app_env,
        "IS_PRODUCTION": is_production,
        "DEBUG": debug_enabled,
        "SECRET_KEY": secret_key,
        "FORCE_HTTPS": force_https,
        "ENABLE_HSTS": enable_hsts,
        "TRUST_PROXY_COUNT": trust_proxy_count,
        "SESSION_COOKIE_NAME": "__Host-session" if (is_production and session_cookie_secure) else "studio_session",
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": os.getenv("SESSION_COOKIE_SAMESITE", "Lax").strip() or "Lax",
        "SESSION_COOKIE_SECURE": session_cookie_secure,
        "PERMANENT_SESSION_LIFETIME": timedelta(hours=session_hours),
        "SESSION_IDLE_TIMEOUT_SECONDS": idle_minutes * 60,
        "MAX_CONTENT_LENGTH": 64 * 1024,
        # Rate limiting & anti-spam settings
        "LOGIN_MAX_ATTEMPTS_USER": max(3, _as_int(os.getenv("LOGIN_MAX_ATTEMPTS_USER"), 5)),
        "LOGIN_MAX_ATTEMPTS_IP": max(5, _as_int(os.getenv("LOGIN_MAX_ATTEMPTS_IP"), 15)),
        "LOGIN_WINDOW_MINUTES": max(5, _as_int(os.getenv("LOGIN_WINDOW_MINUTES"), 15)),
        "LOGIN_LOCKOUT_MINUTES": max(5, _as_int(os.getenv("LOGIN_LOCKOUT_MINUTES"), 15)),
        "ENQUIRY_MAX_PER_15M": max(2, _as_int(os.getenv("ENQUIRY_MAX_PER_15M"), 5)),
        "ENQUIRY_MAX_PER_HOUR": max(5, _as_int(os.getenv("ENQUIRY_MAX_PER_HOUR"), 20)),
        "ENQUIRY_MIN_SUBMIT_SECONDS": max(0, _as_int(os.getenv("ENQUIRY_MIN_SUBMIT_SECONDS"), 2)),
    }
