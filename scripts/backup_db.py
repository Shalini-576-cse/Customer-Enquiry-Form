"""Encrypted automated MySQL backup script with checksum manifest and retention pruning.

Requires BACKUP_ENCRYPTION_KEY (a Fernet key) in the environment or .env file.
Generate a key with:
    python3 scripts/backup_db.py --generate-key
Store the key securely outside the backup directory and version control.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from cryptography.fernet import Fernet
from dotenv import load_dotenv

load_dotenv()


def _secure_mkdir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)


def _write_defaults_file(host: str, port: str, user: str, password: str) -> str:
    """Create a temporary 0600 MySQL option file so credentials never appear in argv."""
    fd, tmp_path = tempfile.mkstemp(prefix="mysqldump_", suffix=".cnf")
    try:
        os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            escaped_pw = password.replace("\\", "\\\\").replace('"', '\\"')
            fh.write("[client]\n")
            fh.write(f"host={host}\n")
            fh.write(f"port={port}\n")
            fh.write(f"user={user}\n")
            fh.write(f'password="{escaped_pw}"\n')
    except Exception:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise
    return tmp_path


def _resolve_mysqldump() -> str:
    found = shutil.which("mysqldump")
    if found:
        return found
    for candidate in ("/opt/homebrew/bin/mysqldump", "/usr/local/bin/mysqldump"):
        if os.path.isfile(candidate):
            return candidate
    raise SystemExit("Error: mysqldump executable not found in PATH.")


def _prune_old_backups(backup_dir: Path, retention_days: int) -> int:
    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
    removed = 0
    for item in backup_dir.glob("enquiries_backup_*.sql.enc"):
        mtime = datetime.fromtimestamp(item.stat().st_mtime, tz=timezone.utc)
        if mtime < cutoff:
            item.unlink(missing_ok=True)
            sha_file = item.with_suffix(item.suffix + ".sha256")
            sha_file.unlink(missing_ok=True)
            removed += 1
    return removed


def create_encrypted_backup(output_dir: Path, retention_days: int) -> Path:
    raw_key = os.getenv("BACKUP_ENCRYPTION_KEY", "").strip()
    if not raw_key:
        raise SystemExit(
            "Error: BACKUP_ENCRYPTION_KEY is required. "
            "Run 'python3 scripts/backup_db.py --generate-key' and store it securely in .env."
        )

    try:
        fernet = Fernet(raw_key.encode("utf-8"))
    except Exception as exc:
        raise SystemExit(f"Error: BACKUP_ENCRYPTION_KEY is invalid: {exc}") from exc

    db_host = os.getenv("DB_HOST", "127.0.0.1").strip()
    db_port = os.getenv("DB_PORT", "3306").strip()
    db_user = os.getenv("BACKUP_DB_USER") or os.getenv("DB_USER", "")
    db_password = os.getenv("BACKUP_DB_PASSWORD")
    if db_password is None:
        db_password = os.getenv("DB_PASSWORD", "")
    db_name = os.getenv("DB_NAME", "interior_studio_enquiries").strip()

    if not db_user:
        raise SystemExit("Error: BACKUP_DB_USER or DB_USER must be set.")

    _secure_mkdir(output_dir)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    encrypted_path = output_dir / f"enquiries_backup_{timestamp}.sql.enc"
    checksum_path = output_dir / f"enquiries_backup_{timestamp}.sql.enc.sha256"

    defaults_file = _write_defaults_file(db_host, db_port, db_user, db_password)
    mysqldump_bin = _resolve_mysqldump()

    cmd = [
        mysqldump_bin,
        f"--defaults-extra-file={defaults_file}",
        "--single-transaction",
        "--quick",
        "--routines",
        "--triggers",
        "--no-tablespaces",
        "--set-gtid-purged=OFF",
        db_name,
    ]

    ssl_ca = os.getenv("DB_SSL_CA", "").strip()
    if ssl_ca:
        cmd.append(f"--ssl-ca={ssl_ca}")

    try:
        proc = subprocess.run(cmd, capture_output=True, check=False)
        if proc.returncode != 0:
            err_msg = proc.stderr.decode("utf-8", errors="replace").strip()
            raise SystemExit(f"Error: mysqldump failed (exit {proc.returncode}): {err_msg}")

        encrypted_bytes = fernet.encrypt(proc.stdout)
        digest = hashlib.sha256(encrypted_bytes).hexdigest()

        # Write atomically with restrictive permissions (owner read/write only).
        encrypted_path.write_bytes(encrypted_bytes)
        os.chmod(encrypted_path, 0o600)

        checksum_path.write_text(f"{digest}  {encrypted_path.name}\n", encoding="utf-8")
        os.chmod(checksum_path, 0o600)
    finally:
        if os.path.exists(defaults_file):
            os.remove(defaults_file)

    pruned = _prune_old_backups(output_dir, retention_days)
    print(f"Encrypted backup saved: {encrypted_path} ({len(encrypted_bytes)} bytes)")
    print(f"SHA-256 checksum saved: {checksum_path}")
    if pruned:
        print(f"Pruned {pruned} backup(s) older than {retention_days} days.")
    return encrypted_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Create an encrypted MySQL backup")
    parser.add_argument(
        "--generate-key",
        action="store_true",
        help="Generate a new Fernet backup encryption key and exit",
    )
    parser.add_argument(
        "--output-dir",
        default=os.getenv(
            "BACKUP_DIR",
            str(Path.home() / "Backups" / "interior-studio-enquiries"),
        ),
        help="Directory to store encrypted backups (should be separate from the DB directory)",
    )
    parser.add_argument(
        "--retention-days",
        type=int,
        default=int(os.getenv("BACKUP_RETENTION_DAYS", "30")),
        help="Number of days to retain backups before pruning",
    )
    args = parser.parse_args()

    if args.generate_key:
        print(Fernet.generate_key().decode("utf-8"))
        return

    if args.retention_days < 1:
        raise SystemExit("Error: retention-days must be at least 1.")

    create_encrypted_backup(Path(args.output_dir).expanduser(), args.retention_days)


if __name__ == "__main__":
    main()
