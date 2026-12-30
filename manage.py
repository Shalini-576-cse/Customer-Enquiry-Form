"""Command-line administration tool for migrations, owner account setup, and maintenance.

Never hardcodes credentials. Prompts interactively with getpass unless OWNER_PASSWORD
is supplied via environment variable for automated setup.
"""

from __future__ import annotations

import argparse
import getpass
import os
from pathlib import Path
import sys

from dotenv import load_dotenv

from config import database as db
from security import hash_password, validate_strong_password

load_dotenv()


def _prompt_strong_password(username: str) -> str:
    env_password = os.getenv("OWNER_PASSWORD")
    if env_password is not None:
        err = validate_strong_password(env_password, username)
        if err:
            raise SystemExit(f"Error: {err}")
        return env_password

    while True:
        pw1 = getpass.getpass("Enter strong password (min 12 chars, upper, lower, digit, symbol): ")
        err = validate_strong_password(pw1, username)
        if err:
            print(f"Weak password: {err}", file=sys.stderr)
            continue
        pw2 = getpass.getpass("Confirm password: ")
        if pw1 != pw2:
            print("Passwords do not match. Please try again.", file=sys.stderr)
            continue
        return pw1


def cmd_create_owner(args: argparse.Namespace) -> None:
    email = args.email.strip().lower()
    full_name = args.full_name.strip()
    if not full_name or len(full_name) > 100:
        raise SystemExit("Error: full name must be between 1 and 100 characters.")
    if "@" not in email or len(email) > 254:
        raise SystemExit("Error: provide a valid email address.")
    if db.is_admin_setup_completed():
        raise SystemExit("Error: initial admin setup is already complete.")

    password = _prompt_strong_password(email.split("@", 1)[0])
    password_hash = hash_password(password)
    owner_id = db.create_initial_owner(full_name, email, password_hash)
    print(f"Initial admin account created successfully (id={owner_id}).")


def cmd_reset_password(args: argparse.Namespace) -> None:
    username = args.email.strip().lower()
    owner = db.get_admin_by_email(username)
    if owner is None:
        raise SystemExit(f"Error: owner account '{username}' not found.")

    password = _prompt_strong_password(username)
    password_hash = hash_password(password)
    db.update_admin_password(int(owner["id"]), password_hash)
    print("Password updated and lockout cleared.")


def cmd_migrate(_args: argparse.Namespace) -> None:
    schema_path = Path(__file__).resolve().parent / "database" / "schema.sql"
    sql_text = schema_path.read_text(encoding="utf-8")
    statements = [s.strip() for s in sql_text.split(";") if s.strip()]

    with db.get_connection() as conn:
        cursor = conn.cursor()
        try:
            for stmt in statements:
                if stmt.upper().startswith("CREATE DATABASE") or stmt.upper().startswith("USE "):
                    continue
                cursor.execute(stmt)
            conn.commit()
        finally:
            cursor.close()
    print("Database schema migration completed successfully.")


def cmd_purge_rate_limits(args: argparse.Namespace) -> None:
    deleted = db.purge_expired_rate_limits(older_than_hours=args.hours)
    print(f"Purged {deleted} expired rate-limit record(s).")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Interior Design Studio administration CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_create = sub.add_parser("create-owner", help="Create an initial owner account")
    p_create.add_argument("--full-name", required=True, help="Admin full name")
    p_create.add_argument("--email", required=True, help="Admin email address")
    p_create.set_defaults(func=cmd_create_owner)

    p_reset = sub.add_parser("reset-owner-password", help="Reset an owner account password")
    p_reset.add_argument("--email", required=True, help="Owner email address")
    p_reset.set_defaults(func=cmd_reset_password)

    p_migrate = sub.add_parser("migrate", help="Apply database schema migrations")
    p_migrate.set_defaults(func=cmd_migrate)

    p_purge = sub.add_parser("purge-rate-limits", help="Delete expired rate-limit entries")
    p_purge.add_argument("--hours", type=int, default=24, help="Retention age in hours")
    p_purge.set_defaults(func=cmd_purge_rate_limits)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
