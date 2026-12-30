"""Interior Design Studio Enquiry Management Web Application."""

from __future__ import annotations

from datetime import datetime
from functools import wraps
import os
from typing import Any, Callable

from dotenv import load_dotenv
from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.middleware.proxy_fix import ProxyFix

from config import database as db
from config.settings import build_app_config
import security as sec
from validators import (
    ALLOWED_SERVICES,
    ALLOWED_STATUSES,
    validate_enquiry_payload,
    validate_admin_registration,
    validate_search_query,
    validate_status,
    validate_status_filter,
)

load_dotenv()


def _parse_iso_naive(value: str | None) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.replace(tzinfo=None)
    except ValueError:
        return None


def _is_https_request() -> bool:
    return request.is_secure or request.headers.get("X-Forwarded-Proto", "").split(",")[0].strip().lower() == "https"


def _clear_session_cookie(response: Response, app: Flask) -> Response:
    cookie_name = app.config.get("SESSION_COOKIE_NAME", "studio_session")
    response.delete_cookie(
        cookie_name,
        path="/",
        httponly=True,
        samesite=app.config.get("SESSION_COOKIE_SAMESITE", "Lax"),
        secure=bool(app.config.get("SESSION_COOKIE_SECURE", False)),
    )
    return response


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    """Application factory for the Interior Design Studio web application."""
    app = Flask(__name__)

    base_config = build_app_config()
    app.config.update(base_config)
    if test_config:
        app.config.update(test_config)

    proxy_count = int(app.config.get("TRUST_PROXY_COUNT", 0))
    if proxy_count > 0:
        app.wsgi_app = ProxyFix(  # type: ignore[assignment]
            app.wsgi_app,
            x_for=proxy_count,
            x_proto=proxy_count,
            x_host=proxy_count,
            x_port=proxy_count,
        )

    def _get_authenticated_owner() -> dict[str, Any] | None:
        """Validate session existence, idle timeout, and password_changed_at freshness."""
        owner_id = session.get("owner_id")
        if not owner_id or not isinstance(owner_id, int):
            return None

        now = sec.utc_now_naive()
        last_active = _parse_iso_naive(session.get("session_last_active"))
        idle_limit = int(app.config.get("SESSION_IDLE_TIMEOUT_SECONDS", 1800))
        if last_active is None or (now - last_active).total_seconds() > idle_limit:
            session.clear()
            return None

        try:
            owner = db.get_admin_by_id(owner_id)
        except db.DatabaseError:
            return None

        if owner is None or owner.get("approval_status") != "approved":
            session.clear()
            return None

        pw_changed_db = owner.get("password_changed_at")
        pw_changed_session = _parse_iso_naive(session.get("pw_changed_at"))
        if isinstance(pw_changed_db, datetime) and pw_changed_session is not None:
            if pw_changed_db.replace(tzinfo=None) > pw_changed_session:
                session.clear()
                return None

        session["session_last_active"] = now.isoformat()
        return owner

    def login_required(view: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(view)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            owner = g.get("current_owner")
            if owner is None:
                sec.record_security_event(
                    "unauthorized_access",
                    details=f"Redirected unauthenticated access to {request.path}",
                )
                return redirect(url_for("login", next=request.full_path.rstrip("?")))
            return view(*args, **kwargs)

        return wrapped

    def api_login_required(view: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(view)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            owner = g.get("current_owner")
            if owner is None:
                sec.record_security_event(
                    "unauthorized_access",
                    details=f"Blocked unauthenticated API access to {request.method} {request.path}",
                )
                return jsonify({"error": "Authentication required."}), 401
            return view(*args, **kwargs)

        return wrapped

    @app.before_request
    def enforce_https_and_load_owner() -> Response | None:
        if app.config.get("FORCE_HTTPS") and not _is_https_request():
            https_url = request.url.replace("http://", "https://", 1)
            return redirect(https_url, code=301)

        g.current_owner = _get_authenticated_owner()
        return None

    def _setup_completed_for_template() -> bool:
        if request.path != "/login":
            return True
        try:
            return db.is_admin_setup_completed()
        except db.DatabaseError:
            return True

    @app.context_processor
    def inject_template_globals() -> dict[str, Any]:
        return {
            "csrf_token": sec.get_or_create_csrf_token(),
            "services": ALLOWED_SERVICES,
            "statuses": ALLOWED_STATUSES,
            "site_title": "Interior Design Studio",
            "current_owner": g.get("current_owner"),
            "is_production": bool(app.config.get("IS_PRODUCTION", False)),
            "admin_setup_completed": _setup_completed_for_template(),
        }

    @app.after_request
    def apply_security_headers(response: Response) -> Response:
        csp_parts = [
            "default-src 'self'",
            "style-src 'self' https://fonts.googleapis.com",
            "font-src 'self' https://fonts.gstatic.com",
            "script-src 'self'",
            "img-src 'self' data:",
            "connect-src 'self'",
            "object-src 'none'",
            "frame-ancestors 'none'",
            "base-uri 'self'",
            "form-action 'self'",
        ]
        if app.config.get("FORCE_HTTPS") and _is_https_request():
            csp_parts.append("upgrade-insecure-requests")

        response.headers["Content-Security-Policy"] = "; ".join(csp_parts)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"

        # Enable HSTS only when explicitly deployed with HTTPS in production.
        if app.config.get("ENABLE_HSTS") and _is_https_request():
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

        # Never cache authenticated views, login pages, or API responses.
        if (
            request.path.startswith("/dashboard")
            or request.path.startswith("/account")
            or request.path.startswith("/api/")
            or request.path in {"/login", "/register", "/logout"}
        ):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
            response.headers["Pragma"] = "no-cache"
            response.headers["Expires"] = "0"

        return response

    def _establish_owner_session(owner: dict[str, Any]) -> None:
        """Regenerate session completely on login or password change."""
        now = sec.utc_now_naive()
        pw_changed_at = owner.get("password_changed_at")
        pw_changed_iso = pw_changed_at.replace(tzinfo=None).isoformat() if isinstance(pw_changed_at, datetime) else now.isoformat()

        session.clear()
        session.permanent = True
        session["owner_id"] = int(owner["id"])
        session["owner_username"] = str(owner.get("email", ""))
        session["session_issued_at"] = now.isoformat()
        session["session_last_active"] = now.isoformat()
        session["pw_changed_at"] = pw_changed_iso
        sec.get_or_create_csrf_token()

    def _check_enquiry_spam(payload: dict[str, Any], cleaned: dict[str, str]) -> tuple[str | None, int]:
        """Run honeypot, timing, content-spam, duplicate, and rate-limit checks.

        Returns (error_message_or_honeypot_sentinel, http_status).
        """
        # 1. Honeypot check: bots fill hidden 'website' field.
        honeypot_val = str(payload.get("website") or "").strip()
        if honeypot_val:
            sec.record_security_event("spam_blocked", details="Honeypot field populated")
            return "__HONEYPOT__", 200

        # 2. Signed form timing token check (minimum submit time prevents instant bots).
        min_secs = int(app.config.get("ENQUIRY_MIN_SUBMIT_SECONDS", 2))
        form_token = payload.get("form_token")
        if not sec.verify_form_token(form_token if isinstance(form_token, str) else None, min_seconds=min_secs):
            sec.record_security_event("spam_blocked", details="Invalid or too-fast enquiry form token")
            return "Please wait a moment and submit the enquiry form again.", 400

        # 3. Content spam heuristic check.
        if sec.is_spam_message(cleaned.get("message", "")):
            sec.record_security_event("spam_blocked", details="Message triggered spam heuristic")
            return "Your message could not be accepted. Please remove excessive links or repeated characters.", 400

        # 4. Per-IP sliding-window rate limit check.
        ip_addr = sec.get_client_ip()
        retry_after = sec.check_and_record_enquiry_rate_limit(ip_addr)
        if retry_after > 0:
            sec.record_security_event("rate_limited", details=f"Enquiry rate limit hit ({retry_after}s)")
            return "Too many enquiries submitted recently. Please wait a few minutes and try again.", 429

        # 5. Duplicate submission check (same email + message within 10 minutes).
        if db.has_recent_duplicate_enquiry(cleaned["email"], cleaned["message"], minutes=10):
            return "This enquiry was already submitted recently. Our team will be in touch shortly.", 409

        return None, 200

    # ------------------------------------------------------------------
    # Public Customer Enquiry Form Routes
    # ------------------------------------------------------------------

    @app.route("/", methods=["GET", "POST"])
    def enquiry_form() -> Response | str | tuple[str, int]:
        if request.method == "GET":
            raw_ref = request.args.get("submitted", "").strip()
            success_ref = raw_ref if raw_ref.isdigit() else None
            return render_template(
                "enquiry_form.html",
                form_data={},
                errors={},
                form_error=None,
                success_ref=success_ref,
                form_token=sec.generate_form_token(),
            )

        # Standard HTML form POST (works even if JavaScript is disabled).
        if not sec.is_valid_csrf_token(sec.extract_csrf_token()):
            return (
                render_template(
                    "enquiry_form.html",
                    form_data=request.form.to_dict(),
                    errors={},
                    form_error="Your session token expired. Please submit the form again.",
                    success_ref=None,
                    form_token=sec.generate_form_token(),
                ),
                400,
            )

        raw_payload = request.form.to_dict()
        cleaned, errors = validate_enquiry_payload(raw_payload)
        if errors:
            return (
                render_template(
                    "enquiry_form.html",
                    form_data=cleaned,
                    errors=errors,
                    form_error="Please review the highlighted fields and try again.",
                    success_ref=None,
                    form_token=sec.generate_form_token(),
                ),
                400,
            )

        try:
            spam_result, status_code = _check_enquiry_spam(raw_payload, cleaned)
            if spam_result == "__HONEYPOT__":
                # Silent accept prevents bots from learning which field tripped detection.
                return redirect(url_for("enquiry_form", submitted=""))
            if spam_result is not None:
                return (
                    render_template(
                        "enquiry_form.html",
                        form_data=cleaned,
                        errors={},
                        form_error=spam_result,
                        success_ref=None,
                        form_token=sec.generate_form_token(),
                    ),
                    status_code,
                )

            enquiry_id = db.create_enquiry(
                name=cleaned["name"],
                phone=cleaned["phone"],
                email=cleaned["email"],
                service=cleaned["service"],
                message=cleaned["message"],
            )
        except db.DatabaseError:
            app.logger.error("Database error while saving enquiry")
            return (
                render_template(
                    "enquiry_form.html",
                    form_data=cleaned,
                    errors={},
                    form_error="We could not save your enquiry right now. Please try again shortly.",
                    success_ref=None,
                    form_token=sec.generate_form_token(),
                ),
                503,
            )

        return redirect(url_for("enquiry_form", submitted=enquiry_id))

    @app.route("/api/enquiries", methods=["POST"])
    def api_create_enquiry() -> tuple[Response, int]:
        if not sec.is_valid_csrf_token(sec.extract_csrf_token()):
            return (
                jsonify({"error": "Your session token is invalid or expired. Please refresh and try again."}),
                400,
            )

        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "Invalid JSON request body."}), 400

        cleaned, errors = validate_enquiry_payload(payload)
        if errors:
            return (
                jsonify(
                    {
                        "error": "Please review the highlighted fields and correct any errors.",
                        "field_errors": errors,
                    }
                ),
                400,
            )

        try:
            spam_result, status_code = _check_enquiry_spam(payload, cleaned)
            if spam_result == "__HONEYPOT__":
                return (
                    jsonify(
                        {
                            "id": None,
                            "status": "New",
                            "message": "Thank you for your enquiry. Our team will be in touch shortly.",
                        }
                    ),
                    201,
                )
            if spam_result is not None:
                resp = jsonify({"error": spam_result})
                if status_code == 429:
                    resp.headers["Retry-After"] = "60"
                return resp, status_code

            enquiry_id = db.create_enquiry(
                name=cleaned["name"],
                phone=cleaned["phone"],
                email=cleaned["email"],
                service=cleaned["service"],
                message=cleaned["message"],
            )
        except db.DatabaseError:
            app.logger.error("Database error while saving enquiry via API")
            return jsonify({"error": "We could not save your enquiry right now. Please try again shortly."}), 503

        return (
            jsonify(
                {
                    "id": enquiry_id,
                    "status": "New",
                    "message": "Thank you for your enquiry. Our team will be in touch shortly.",
                }
            ),
            201,
        )

    # ------------------------------------------------------------------
    # Owner Authentication Routes
    # ------------------------------------------------------------------

    @app.route("/register", methods=["GET", "POST"])
    def register() -> Response | str | tuple[str, int]:
        """Create the one and only public initial owner account."""
        if g.get("current_owner") is not None:
            return redirect(url_for("dashboard"))
        try:
            if db.is_admin_setup_completed():
                flash("Initial account setup is already complete. Please sign in.", "error")
                return redirect(url_for("login"))
        except db.DatabaseError:
            app.logger.error("Database error while checking initial admin setup")
            return render_template("error.html", code=503, title="Service Unavailable",
                                   message="Account setup is temporarily unavailable."), 503

        values = {"full_name": "", "email": ""}
        errors: dict[str, str] = {}
        if request.method == "POST":
            if not sec.is_valid_csrf_token(sec.extract_csrf_token()):
                return render_template("register.html", values=values, errors=errors,
                                       error="Your session expired. Please try again."), 400
            raw = request.form
            values, errors = validate_admin_registration(raw, sec.validate_strong_password)
            if not errors:
                password = str(raw.get("password", ""))
                try:
                    admin_id = db.create_initial_owner(
                        values["full_name"], values["email"], sec.hash_password(password)
                    )
                    admin = db.get_admin_by_id(admin_id)
                    if admin is None:
                        raise db.DatabaseError("Created admin account could not be retrieved.")
                    _establish_owner_session(admin)
                    sec.record_security_event("initial_admin_registration", username_attempted=values["email"])
                    flash("Your admin account is ready.", "success")
                    return redirect(url_for("dashboard"))
                except db.DuplicateEmailError:
                    errors["email"] = "An account with that email address already exists."
                except db.AdminAlreadyExistsError:
                    flash("Initial account setup is already complete. Please sign in.", "error")
                    return redirect(url_for("login"))
                except db.DatabaseError:
                    app.logger.error("Database error during initial admin registration")
                    return render_template("register.html", values=values, errors=errors,
                                           error="Registration is temporarily unavailable. Please try again."), 503
            if errors:
                return render_template("register.html", values=values, errors=errors, error=None), 400
        return render_template("register.html", values=values, errors=errors, error=None)

    @app.route("/login", methods=["GET", "POST"])
    def login() -> Response | str | tuple[str, int]:
        if g.get("current_owner") is not None:
            return redirect(url_for("dashboard"))

        next_param = request.values.get("next", "")
        safe_next = next_param if sec.is_safe_redirect_url(next_param) else ""

        if request.method == "GET":
            return render_template("login.html", error=None, username="", next_url=safe_next)

        if not sec.is_valid_csrf_token(sec.extract_csrf_token()):
            return (
                render_template(
                    "login.html",
                    error="Your session expired. Please try signing in again.",
                    username="",
                    next_url=safe_next,
                ),
                400,
            )

        username = str(request.form.get("email", request.form.get("username", ""))).strip().lower()[:254]
        password = str(request.form.get("password", ""))
        ip_addr = sec.get_client_ip()

        if not username or not password:
            return (
                render_template(
                    "login.html",
                    error="Please enter both email address and password.",
                    username=username,
                    next_url=safe_next,
                ),
                400,
            )

        try:
            wait_seconds = sec.check_login_rate_limit(ip_addr, username)
            if wait_seconds > 0:
                sec.record_security_event(
                    "rate_limited",
                    username_attempted=username,
                    details=f"Login blocked for {wait_seconds}s",
                )
                resp = app.make_response(
                    (
                        render_template(
                            "login.html",
                            error="Too many sign-in attempts. Please wait and try again later.",
                            username=username,
                            next_url=safe_next,
                        ),
                        429,
                    )
                )
                resp.headers["Retry-After"] = str(wait_seconds)
                return resp

            owner = db.get_admin_by_email(username)
            now = sec.utc_now_naive()

            if owner is None:
                sec.verify_dummy_password(password)
                sec.record_failed_login_limit(ip_addr, username)
                sec.record_security_event(
                    "login_failure",
                    username_attempted=username,
                    details="Unknown email address",
                )
                return (
                    render_template(
                        "login.html",
                        error="Invalid email address or password.",
                        username=username,
                        next_url=safe_next,
                    ),
                    401,
                )

            locked_until = owner.get("locked_until")
            if isinstance(locked_until, datetime) and locked_until.replace(tzinfo=None) > now:
                remaining = int((locked_until.replace(tzinfo=None) - now).total_seconds()) + 1
                sec.record_security_event(
                    "login_locked",
                    username_attempted=username,
                    details=f"Account locked for {remaining}s",
                )
                resp = app.make_response(
                    (
                        render_template(
                            "login.html",
                            error="Too many sign-in attempts. Please wait and try again later.",
                            username=username,
                            next_url=safe_next,
                        ),
                        429,
                    )
                )
                resp.headers["Retry-After"] = str(remaining)
                return resp

            valid, rehashed = sec.verify_password(str(owner["password_hash"]), password)
            if not valid:
                max_attempts = int(app.config["LOGIN_MAX_ATTEMPTS_USER"])
                lockout_mins = int(app.config["LOGIN_LOCKOUT_MINUTES"])
                attempts, account_locked_until = db.record_admin_login_failure(
                    int(owner["id"]),
                    max_attempts=max_attempts,
                    lockout_minutes=lockout_mins,
                )
                sec.record_failed_login_limit(ip_addr, username)
                event_type = "login_locked" if account_locked_until else "login_failure"
                sec.record_security_event(
                    event_type,
                    username_attempted=username,
                    details=f"Failed attempt #{attempts}",
                )
                return (
                    render_template(
                        "login.html",
                        error="Invalid email address or password.",
                        username=username,
                        next_url=safe_next,
                    ),
                    401,
                )

            if owner.get("role") != "owner" or owner.get("approval_status") != "approved":
                sec.verify_dummy_password(password)
                sec.record_failed_login_limit(ip_addr, username)
                return render_template("login.html", error="Invalid email address or password.",
                                       username=username, next_url=safe_next), 401

            db.record_admin_login_success(int(owner["id"]), rehashed_password=rehashed)
            db.reset_rate_limit(ip_addr, "login_ip")
            db.reset_rate_limit(username, "login_user")

            fresh_owner = db.get_admin_by_id(int(owner["id"])) or owner
            _establish_owner_session(fresh_owner)
            sec.record_security_event("login_success", username_attempted=username)

            target = safe_next or url_for("dashboard")
            return redirect(target)
        except db.DatabaseError:
            app.logger.error("Database error during login")
            return (
                render_template(
                    "login.html",
                    error="Sign-in is temporarily unavailable. Please try again shortly.",
                    username=username,
                    next_url=safe_next,
                ),
                503,
            )

    @app.route("/logout", methods=["POST"])
    def logout() -> Response:
        if not sec.is_valid_csrf_token(sec.extract_csrf_token()):
            flash("Your session expired. Please try again.", "error")
            return redirect(url_for("login"))

        owner = g.get("current_owner")
        if owner is not None:
            sec.record_security_event("logout", username_attempted=str(owner["email"]))

        session.clear()
        resp = redirect(url_for("login"))
        flash("You have been signed out securely.", "success")
        return _clear_session_cookie(resp, app)

    @app.route("/account/password", methods=["GET", "POST"])
    @login_required
    def change_password() -> Response | str | tuple[str, int]:
        owner = g.current_owner
        if request.method == "GET":
            return render_template("change_password.html", error=None)

        if not sec.is_valid_csrf_token(sec.extract_csrf_token()):
            return render_template("change_password.html", error="Your session token expired. Please try again."), 400

        current_pw = str(request.form.get("current_password", ""))
        new_pw = str(request.form.get("new_password", ""))
        confirm_pw = str(request.form.get("confirm_password", ""))

        if not current_pw or not new_pw or not confirm_pw:
            return render_template("change_password.html", error="All password fields are required."), 400

        if new_pw != confirm_pw:
            return render_template("change_password.html", error="New passwords do not match."), 400

        policy_error = sec.validate_strong_password(new_pw, str(owner["email"]).split("@", 1)[0])
        if policy_error:
            return render_template("change_password.html", error=policy_error), 400

        try:
            wait_seconds = sec.seconds_until_unblocked(str(owner["id"]), "password_change")
            if wait_seconds > 0:
                return (
                    render_template(
                        "change_password.html",
                        error="Too many failed password attempts. Please wait and try again later.",
                    ),
                    429,
                )

            valid, _ = sec.verify_password(str(owner["password_hash"]), current_pw)
            if not valid:
                db.record_rate_limit_attempt(
                    bucket_key=str(owner["id"]),
                    action="password_change",
                    window_seconds=900,
                    max_attempts=5,
                    block_seconds=900,
                )
                sec.record_security_event(
                    "login_failure",
                    username_attempted=str(owner["email"]),
                    details="Incorrect current password during password change",
                )
                return render_template("change_password.html", error="Current password is incorrect."), 400

            same_as_old, _ = sec.verify_password(str(owner["password_hash"]), new_pw)
            if same_as_old:
                return (
                    render_template(
                        "change_password.html",
                        error="New password must be different from your current password.",
                    ),
                    400,
                )

            new_hash = sec.hash_password(new_pw)
            changed_at = db.update_admin_password(int(owner["id"]), new_hash)
            db.reset_rate_limit(str(owner["id"]), "password_change")

            updated_owner = dict(owner)
            updated_owner["password_hash"] = new_hash
            updated_owner["password_changed_at"] = changed_at
            _establish_owner_session(updated_owner)

            sec.record_security_event("password_changed", username_attempted=str(owner["email"]))
            flash("Your password has been updated securely.", "success")
            return redirect(url_for("dashboard"))
        except db.DatabaseError:
            app.logger.error("Database error during password change")
            return render_template("change_password.html", error="Could not update password right now."), 503

    # ------------------------------------------------------------------
    # Protected Owner Dashboard Routes
    # ------------------------------------------------------------------

    @app.route("/dashboard", methods=["GET"])
    @login_required
    def dashboard() -> str | tuple[str, int]:
        search = validate_search_query(request.args.get("q", ""))
        status_filter = validate_status_filter(request.args.get("status", ""))

        try:
            enquiries = db.fetch_enquiries(search=search, status=status_filter)
            db_error = None
        except db.DatabaseError:
            app.logger.error("Database error while loading dashboard enquiries")
            enquiries = []
            db_error = "Unable to connect to the database to load enquiries. Please try again shortly."

        return (
            render_template(
                "dashboard.html",
                enquiries=enquiries,
                search=search,
                status_filter=status_filter,
                db_error=db_error,
            ),
            503 if db_error else 200,
        )

    @app.route("/api/enquiries", methods=["GET"])
    @api_login_required
    def api_list_enquiries() -> tuple[Response, int]:
        search = validate_search_query(request.args.get("q", ""))
        raw_status = request.args.get("status", "")
        if raw_status.strip() and not validate_status_filter(raw_status):
            return jsonify({"error": "Invalid status filter."}), 400
        status_filter = validate_status_filter(raw_status)

        try:
            enquiries = db.fetch_enquiries(search=search, status=status_filter)
        except db.DatabaseError:
            app.logger.error("Database error while listing enquiries via API")
            return jsonify({"error": "Unable to load enquiries right now."}), 503

        return jsonify({"enquiries": enquiries, "count": len(enquiries)}), 200

    @app.route("/api/enquiries/<int:enquiry_id>/status", methods=["PATCH"])
    @api_login_required
    def api_update_status(enquiry_id: int) -> tuple[Response, int]:
        if not sec.is_valid_csrf_token(sec.extract_csrf_token()):
            return jsonify({"error": "Invalid or expired session token. Please refresh and try again."}), 400

        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "Invalid JSON request body."}), 400

        status, error = validate_status(payload.get("status"))
        if error or status is None:
            return jsonify({"error": error or "Invalid status value."}), 400

        try:
            updated = db.update_enquiry_status(enquiry_id, status)
        except db.DatabaseError:
            app.logger.error("Database error while updating enquiry status")
            return jsonify({"error": "Could not update status due to a database error."}), 503

        if updated is None:
            return jsonify({"error": "Enquiry not found."}), 404

        return (
            jsonify(
                {
                    "enquiry": updated,
                    "message": f"Status for {updated['name']} updated to {updated['status']}.",
                }
            ),
            200,
        )

    @app.route("/api/enquiries/<int:enquiry_id>", methods=["DELETE"])
    @api_login_required
    def api_delete_enquiry(enquiry_id: int) -> tuple[Response, int]:
        if not sec.is_valid_csrf_token(sec.extract_csrf_token()):
            return jsonify({"error": "Invalid or expired session token. Please refresh and try again."}), 400

        try:
            deleted = db.delete_enquiry(enquiry_id)
        except db.DatabaseError:
            app.logger.error("Database error while deleting enquiry")
            return jsonify({"error": "Could not delete enquiry due to a database error."}), 503

        if not deleted:
            return jsonify({"error": "Enquiry not found."}), 404

        return jsonify({"deleted": True, "id": enquiry_id, "message": "Enquiry permanently deleted."}), 200

    # Progressive-enhancement POST fallbacks for non-JS environments
    @app.route("/dashboard/enquiries/<int:enquiry_id>/status", methods=["POST"])
    @login_required
    def form_update_status(enquiry_id: int) -> Response:
        if not sec.is_valid_csrf_token(sec.extract_csrf_token()):
            flash("Your session token expired. Please try again.", "error")
            return redirect(url_for("dashboard"))

        status, error = validate_status(request.form.get("status"))
        if error or status is None:
            flash(error or "Invalid status value.", "error")
            return redirect(url_for("dashboard"))

        try:
            updated = db.update_enquiry_status(enquiry_id, status)
        except db.DatabaseError:
            app.logger.error("Database error while updating enquiry status via form")
            flash("Could not update status due to a database error.", "error")
            return redirect(url_for("dashboard"))

        if updated is None:
            flash("Enquiry not found.", "error")
        else:
            flash(f"Status updated to {updated['status']}.", "success")

        return redirect(
            url_for(
                "dashboard",
                q=validate_search_query(request.form.get("q", "")) or None,
                status=validate_status_filter(request.form.get("filter_status", "")) or None,
            )
        )

    @app.route("/dashboard/enquiries/<int:enquiry_id>/delete", methods=["GET", "POST"])
    @login_required
    def form_delete_enquiry(enquiry_id: int) -> Response | str | tuple[str, int]:
        if request.method == "GET":
            try:
                enquiry = db.fetch_enquiry_by_id(enquiry_id)
            except db.DatabaseError:
                app.logger.error("Database error while fetching enquiry for deletion")
                return (
                    render_template(
                        "error.html",
                        code=503,
                        title="Database Unavailable",
                        message="Could not retrieve the enquiry right now.",
                    ),
                    503,
                )
            if enquiry is None:
                abort(404)
            return render_template("confirm_delete.html", enquiry=enquiry)

        if not sec.is_valid_csrf_token(sec.extract_csrf_token()):
            flash("Your session token expired. Please try again.", "error")
            return redirect(url_for("dashboard"))

        try:
            deleted = db.delete_enquiry(enquiry_id)
        except db.DatabaseError:
            app.logger.error("Database error while deleting enquiry via form")
            flash("Could not delete enquiry due to a database error.", "error")
            return redirect(url_for("dashboard"))

        if deleted:
            flash("Enquiry permanently deleted.", "success")
        else:
            flash("Enquiry was already removed.", "error")

        return redirect(url_for("dashboard"))

    # ------------------------------------------------------------------
    # Error Handlers (Never leak stack traces or internal details)
    # ------------------------------------------------------------------

    @app.errorhandler(404)
    def handle_not_found(_error: Exception) -> tuple[Response | str, int]:
        if request.path.startswith("/api/"):
            return jsonify({"error": "Requested resource was not found."}), 404
        return (
            render_template(
                "error.html",
                code=404,
                title="Page Not Found",
                message="The page you are looking for does not exist.",
            ),
            404,
        )

    @app.errorhandler(405)
    def handle_method_not_allowed(_error: Exception) -> tuple[Response | str, int]:
        if request.path.startswith("/api/"):
            return jsonify({"error": "Method not allowed."}), 405
        return (
            render_template(
                "error.html",
                code=405,
                title="Method Not Allowed",
                message="This action is not supported for the requested address.",
            ),
            405,
        )

    @app.errorhandler(413)
    def handle_payload_too_large(_error: Exception) -> tuple[Response | str, int]:
        if request.path.startswith("/api/"):
            return jsonify({"error": "Submitted request is too large."}), 413
        return (
            render_template(
                "error.html",
                code=413,
                title="Request Too Large",
                message="The submitted content exceeds the allowed size limit.",
            ),
            413,
        )

    @app.errorhandler(500)
    def handle_internal_error(_error: Exception) -> tuple[Response | str, int]:
        if request.path.startswith("/api/"):
            return jsonify({"error": "An unexpected server error occurred."}), 500
        return (
            render_template(
                "error.html",
                code=500,
                title="Something Went Wrong",
                message="An unexpected error occurred while processing your request.",
            ),
            500,
        )

    return app


app = create_app()


if __name__ == "__main__":
    port = int(os.getenv("PORT", "5001").strip())
    app.run(host="127.0.0.1", port=port, debug=bool(app.config.get("DEBUG", False)))
