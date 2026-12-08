#!/usr/bin/env python3
"""Secure File Vault — core logic.

Defensive / legal only. Only store and share files you own or have written
permission to share. No exploit code, no attack features.

How it works:
  - Every uploaded file gets its OWN encryption key, generated at runtime
    with Fernet.generate_key(). The key is never hardcoded and never put
    in a file name — it lives only in the SQLite database.
  - The file itself is stored encrypted (AES-128-CBC + HMAC via Fernet).
  - A share link is a random unguessable token. It can have an expiry date,
    an optional password, and a download-once option.
  - Every download is logged (who/when) and shown on the admin page.
"""
import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

import db as dbmod

MAX_FILE_SIZE = 50 * 1024 * 1024  # 50 MB


class VaultError(Exception):
    """Any vault operation failure (not found, expired, wrong password...)."""


def _now():
    return datetime.now(timezone.utc)


def _now_iso():
    return _now().strftime("%Y-%m-%d %H:%M:%S UTC")


def _parse_dt(text):
    if not text:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S UTC", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _hash_password(password, salt=None):
    """PBKDF2-HMAC-SHA256 password hash. Stored as 'salt_hex$hash_hex'."""
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return f"{salt.hex()}${digest.hex()}"


def _check_password(password, stored):
    try:
        salt_hex, digest_hex = stored.split("$", 1)
    except ValueError:
        return False
    candidate = _hash_password(password, salt=bytes.fromhex(salt_hex))
    return secrets.compare_digest(candidate, stored)


def store_file(original_name, data, path=None):
    """Encrypt `data` with a fresh per-file key and store it. Returns file id."""
    if len(data) > MAX_FILE_SIZE:
        raise VaultError(f"File is too large (max {MAX_FILE_SIZE // 1024 // 1024} MB).")
    key = Fernet.generate_key()  # random key, generated at runtime, never hardcoded
    ciphertext = Fernet(key).encrypt(data)
    return dbmod.add_file(original_name, len(data), key, ciphertext,
                          _now_iso(), path=path)


def get_file(file_id, path=None):
    """Decrypt and return (original_name, data) for a stored file."""
    row = dbmod.get_file_row(file_id, path=path)
    if not row:
        raise VaultError(f"File #{file_id} not found.")
    try:
        data = Fernet(row["key"]).decrypt(row["ciphertext"])
    except InvalidToken:
        raise VaultError("Stored file is corrupted — decryption failed.")
    return row["original_name"], data


def create_share(file_id, days_valid=7, password=None, download_once=False, path=None):
    """Create a share link for a file. Returns the share dict (with token)."""
    if not dbmod.get_file_row(file_id, path=path):
        raise VaultError(f"File #{file_id} not found.")
    token = secrets.token_urlsafe(24)
    expires_at = None
    if days_valid is not None and days_valid > 0:
        expires_at = (_now() + timedelta(days=days_valid)).strftime("%Y-%m-%d %H:%M:%S UTC")
    password_hash = _hash_password(password) if password else None
    share_id = dbmod.add_share(file_id, token, expires_at, password_hash,
                               download_once, _now_iso(), path=path)
    return {"id": share_id, "file_id": file_id, "token": token,
            "expires_at": expires_at, "download_once": download_once,
            "password_protected": bool(password)}


def download_by_token(token, password=None, note="", path=None):
    """Download a file through a share token.

    Enforces expiry, password and download-once. Logs the download.
    Returns (original_name, data). Raises VaultError on any problem.
    """
    share = dbmod.get_share_by_token(token, path=path)
    if not share:
        raise VaultError("This share link does not exist.")
    if share["expires_at"]:
        expiry = _parse_dt(share["expires_at"])
        if expiry and _now() > expiry:
            raise VaultError("This share link has expired.")
    if share["password_hash"]:
        if not password or not _check_password(password, share["password_hash"]):
            raise VaultError("Wrong password for this share link.")
    if share["download_once"] and share["downloads"] >= 1:
        raise VaultError("This link was download-once and has already been used.")
    name, data = get_file(share["file_id"], path=path)
    dbmod.log_download(share["id"], _now_iso(), note, path=path)
    return name, data


def delete_file(file_id, path=None):
    if not dbmod.get_file_row(file_id, path=path):
        raise VaultError(f"File #{file_id} not found.")
    dbmod.delete_file(file_id, path=path)


def list_files(path=None):
    return dbmod.list_files(path=path)


def list_shares(path=None):
    return dbmod.list_shares(path=path)


def list_downloads(path=None):
    return dbmod.list_downloads(path=path)
