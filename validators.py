"""Shared validation constants and server-side input validators."""

import re
from typing import Mapping

ALLOWED_SERVICES: tuple[str, ...] = (
    "Residential Interior Design",
    "Commercial & Office Design",
    "Kitchen & Bath Renovation",
    "Space Planning & Layout",
    "Lighting & Styling Consultation",
    "Custom Furniture & Joinery",
)

ALLOWED_STATUSES: tuple[str, ...] = ("New", "Contacted", "Closed")

_EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$")
_PHONE_ALLOWED_RE = re.compile(r"^[0-9+\-\s().]+$")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SPACE_COLLAPSE_RE = re.compile(r"\s+")

MAX_NAME_LENGTH = 100
MIN_NAME_LENGTH = 2
MAX_PHONE_LENGTH = 25
MIN_PHONE_DIGITS = 7
MAX_PHONE_DIGITS = 15
MAX_EMAIL_LENGTH = 254
MIN_MESSAGE_LENGTH = 10
MAX_MESSAGE_LENGTH = 2000
MAX_SEARCH_LENGTH = 100


def _collapse_text(raw: object) -> str:
    """Safely convert a value to string, trim edges, and collapse whitespace."""
    if raw is None:
        return ""
    if not isinstance(raw, str):
        return ""
    return _SPACE_COLLAPSE_RE.sub(" ", raw.strip())


def _trim_multiline(raw: object) -> str:
    """Normalize line endings and trim surrounding whitespace for messages."""
    if raw is None or not isinstance(raw, str):
        return ""
    normalized = raw.replace("\r\n", "\n").replace("\r", "\n")
    return normalized.strip()


def validate_enquiry_payload(
    payload: Mapping[str, object],
) -> tuple[dict[str, str], dict[str, str]]:
    """Validate customer enquiry input fields.

    Returns a tuple of (cleaned_data, field_errors).
    """
    cleaned = {
        "name": _collapse_text(payload.get("name")),
        "phone": _collapse_text(payload.get("phone")),
        "email": _collapse_text(payload.get("email")),
        "service": _collapse_text(payload.get("service")),
        "message": _trim_multiline(payload.get("message")),
    }
    errors: dict[str, str] = {}

    # Name
    name = cleaned["name"]
    if not name:
        errors["name"] = "Please enter your full name."
    elif len(name) < MIN_NAME_LENGTH or len(name) > MAX_NAME_LENGTH:
        errors["name"] = f"Name must be between {MIN_NAME_LENGTH} and {MAX_NAME_LENGTH} characters."
    elif _CONTROL_CHAR_RE.search(name):
        errors["name"] = "Name contains invalid control characters."
    elif not any(ch.isalpha() for ch in name):
        errors["name"] = "Please enter a valid name containing letters."

    # Phone number
    phone = cleaned["phone"]
    digits_only = "".join(ch for ch in phone if ch.isdigit())
    if not phone:
        errors["phone"] = "Please enter your phone number."
    elif len(phone) > MAX_PHONE_LENGTH or not _PHONE_ALLOWED_RE.match(phone):
        errors["phone"] = "Use digits and optional +, -, spaces, or parentheses only."
    elif len(digits_only) < MIN_PHONE_DIGITS or len(digits_only) > MAX_PHONE_DIGITS:
        errors["phone"] = (
            f"Enter a valid phone number containing {MIN_PHONE_DIGITS} to {MAX_PHONE_DIGITS} digits."
        )

    # Email address
    email = cleaned["email"]
    if not email:
        errors["email"] = "Please enter your email address."
    elif len(email) > MAX_EMAIL_LENGTH or _CONTROL_CHAR_RE.search(email) or not _EMAIL_RE.match(email):
        errors["email"] = "Enter an email address in the format name@example.com."

    # Service
    service = cleaned["service"]
    if not service:
        errors["service"] = "Please select an interior design service."
    elif service not in ALLOWED_SERVICES:
        errors["service"] = "Please choose a valid service from the list."

    # Message
    message = cleaned["message"]
    if not message:
        errors["message"] = "Please share a brief description of your project."
    elif len(message) < MIN_MESSAGE_LENGTH:
        errors["message"] = f"Please provide at least {MIN_MESSAGE_LENGTH} characters about your enquiry."
    elif len(message) > MAX_MESSAGE_LENGTH:
        errors["message"] = f"Message must be {MAX_MESSAGE_LENGTH} characters or fewer."
    elif _CONTROL_CHAR_RE.search(message):
        errors["message"] = "Message contains invalid control characters."

    return cleaned, errors


def validate_status(raw_status: object) -> tuple[str | None, str | None]:
    """Validate an enquiry status value against ALLOWED_STATUSES."""
    status = _collapse_text(raw_status)
    if not status:
        return None, "Status is required."
    if status not in ALLOWED_STATUSES:
        allowed = ", ".join(ALLOWED_STATUSES)
        return None, f"Status must be one of: {allowed}."
    return status, None


def validate_search_query(raw_query: object) -> str:
    """Clean and bound a dashboard search query string."""
    query = _collapse_text(raw_query)
    if _CONTROL_CHAR_RE.search(query):
        query = _CONTROL_CHAR_RE.sub("", query).strip()
    return query[:MAX_SEARCH_LENGTH]


def validate_status_filter(raw_status: object) -> str:
    """Return a valid status filter string, or empty string for all statuses."""
    status = _collapse_text(raw_status)
    return status if status in ALLOWED_STATUSES else ""


def validate_admin_registration(
    payload: Mapping[str, object],
    password_checker: object | None = None,
) -> tuple[dict[str, str], dict[str, str]]:
    """Validate initial admin setup or access request payload.

    Returns (cleaned_data_without_passwords, field_errors).
    """
    full_name = _collapse_text(payload.get("full_name"))
    email = _collapse_text(payload.get("email")).lower()
    password = payload.get("password") if isinstance(payload.get("password"), str) else ""
    confirm_password = (
        payload.get("confirm_password") if isinstance(payload.get("confirm_password"), str) else ""
    )

    cleaned = {"full_name": full_name, "email": email}
    errors: dict[str, str] = {}

    if not full_name:
        errors["full_name"] = "Please enter your full name."
    elif len(full_name) < MIN_NAME_LENGTH or len(full_name) > MAX_NAME_LENGTH:
        errors["full_name"] = f"Full name must be between {MIN_NAME_LENGTH} and {MAX_NAME_LENGTH} characters."
    elif _CONTROL_CHAR_RE.search(full_name):
        errors["full_name"] = "Full name contains invalid control characters."
    elif not any(ch.isalpha() for ch in full_name):
        errors["full_name"] = "Please enter a valid full name containing letters."

    if not email:
        errors["email"] = "Please enter your email address."
    elif len(email) > MAX_EMAIL_LENGTH or _CONTROL_CHAR_RE.search(email) or not _EMAIL_RE.match(email):
        errors["email"] = "Enter an email address in the format name@example.com."

    if not password:
        errors["password"] = "Please enter a password."
    elif callable(password_checker):
        email_local = email.split("@", 1)[0] if "@" in email else email
        pw_error = password_checker(password, email_local)
        if pw_error:
            errors["password"] = str(pw_error)

    if not confirm_password:
        errors["confirm_password"] = "Please confirm your password."
    elif password and confirm_password != password:
        errors["confirm_password"] = "Passwords do not match."

    return cleaned, errors
