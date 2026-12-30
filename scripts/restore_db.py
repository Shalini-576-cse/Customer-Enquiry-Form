"""Verify and restore an encrypted MySQL backup produced by scripts/backup_db.py."""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from cryptography.fernet import Fernet, InvalidToken
from dotenv import load_dotenv

load_dotenv()


def _write_defaults_file(host: str, port: str, user: str, password: str) -> str:
    fd, tmp_path = tempfile.mkstemp(prefix="mysqlrestore_", suffix=".cnf")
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


def _resolve_mysql() -> str:
    found = shutil.which("mysql")
    if found:
        return found
    for candidate in ("/opt/homebrew/bin/mysql", "/usr/local/bin/mysql"):
        if os.path.isfile(candidate):
            return candidate
    raise SystemExit("Error: mysql client executable not found in PATH.")


def verify_checksum(backup_path: Path) -> None:
    checksum_path = backup_path.with_suffix(backup_path.suffix + ".sha256")
    if not checksum_path.exists():
        print("Warning: SHA-256 checksum sidecar not found; proceeding with Fernet authentication check.")
        return
    expected = checksum_path.read_text(encoding="utf-8").strip().split()[0]
    actual = hashlib.sha256(backup_path.read_bytes()).hexdigest()
    if actual != expected:
        raise SystemExit("Error: SHA-256 checksum mismatch! Backup file may be corrupted or tampered with.")
    print("SHA-256 checksum verified.")


def decrypt_backup(backup_path: Path) -> bytes:
    raw_key = os.getenv("BACKUP_ENCRYPTION_KEY", "").strip()
    if not raw_key:
        raise SystemExit("Error: BACKUP_ENCRYPTION_KEY environment variable is required.")

    verify_checksum(backup_path)
    fernet = Fernet(raw_key.encode("utf-8"))
    try:
        plaintext = fernet.decrypt(backup_path.read_bytes())
    except InvalidToken as exc:
        raise SystemExit("Error: Decryption failed (wrong key or tampered backup file).") from exc
    print(f"Decryption verified ({len(plaintext)} bytes of SQL).")
    return plaintext


def restore_backup(backup_path: Path, target_db: str, dry_run: bool) -> None:
    plaintext_sql = decrypt_backup(backup_path)
    if dry_run:
        print("Dry-run verification succeeded. No changes were written to MySQL.")
        return

    db_host = os.getenv("DB_HOST", "127.0.0.1").strip()
    db_port = os.getenv("DB_PORT", "3306").strip()
    db_user = os.getenv("RESTORE_DB_USER") or os.getenv("BACKUP_DB_USER") or os.getenv("DB_USER", "")
    db_password = os.getenv("RESTORE_DB_PASSWORD")
    if db_password is None:
        db_password = os.getenv("BACKUP_DB_PASSWORD")
    if db_password is None:
        db_password = os.getenv("DB_PASSWORD", "")

    if not db_user:
        raise SystemExit("Error: RESTORE_DB_USER (or DB_USER) must be set.")

    defaults_file = _write_defaults_file(db_host, db_port, db_user, db_password)
    mysql_bin = _resolve_mysql()

    try:
        proc = subprocess.run(
            [mysql_bin, f"--defaults-extra-file={defaults_file}", target_db],
            input=plaintext_sql,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            err_msg = proc.stderr.decode("utf-8", errors="replace").strip()
            raise SystemExit(f"Error: mysql restore failed (exit {proc.returncode}): {err_msg}")
    finally:
        if os.path.exists(defaults_file):
            os.remove(defaults_file)

    print(f"Backup restored cleanly into database '{target_db}'.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify or restore an encrypted MySQL backup")
    parser.add_argument("backup_file", help="Path to the .sql.enc backup file")
    parser.add_argument(
        "--target-db",
        default=os.getenv("DB_NAME", "interior_studio_enquiries"),
        help="Target database name to restore into",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Only verify checksum and decryptability without modifying MySQL",
    )
    args = parser.parse_args()

    path = Path(args.backup_file).expanduser()
    if not path.is_file():
        raise SystemExit(f"Error: backup file not found: {path}")

    restore_backup(path, args.target_db, args.dry_run)


if __name__ == "__main__":
    main()
