#!/usr/bin/env python3
"""SQLite store for the Secure File Vault.

The per-file encryption key is stored here only (never in a file name).
Ciphertext is stored as a BLOB, so no decrypted or encrypted file ever
sits on disk outside the database.
"""
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).parent / "vault.db"


def get_db(path=None):
    db_path = Path(path) if path else DB_PATH
    conn = sqlite3.connect(db_path)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS files (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               original_name TEXT, size INTEGER,
               key_b64 TEXT, ciphertext BLOB, uploaded_at TEXT)"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS shares (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               file_id INTEGER, token TEXT UNIQUE, expires_at TEXT,
               password_hash TEXT, download_once INTEGER, downloads INTEGER DEFAULT 0,
               created_at TEXT,
               FOREIGN KEY (file_id) REFERENCES files(id))"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS downloads (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               share_id INTEGER, downloaded_at TEXT, note TEXT,
               FOREIGN KEY (share_id) REFERENCES shares(id))"""
    )
    conn.commit()
    return conn


def add_file(original_name, size, key, ciphertext, uploaded_at, path=None):
    conn = get_db(path)
    cur = conn.execute(
        "INSERT INTO files (original_name, size, key_b64, ciphertext, uploaded_at)"
        " VALUES (?, ?, ?, ?, ?)",
        (original_name, size, key.decode("utf-8"), ciphertext, uploaded_at))
    file_id = cur.lastrowid
    conn.commit()
    conn.close()
    return file_id


def get_file_row(file_id, path=None):
    conn = get_db(path)
    row = conn.execute(
        "SELECT id, original_name, size, key_b64, ciphertext, uploaded_at"
        " FROM files WHERE id = ?", (file_id,)).fetchone()
    conn.close()
    if not row:
        return None
    return {"id": row[0], "original_name": row[1], "size": row[2],
            "key": row[3].encode("utf-8"), "ciphertext": row[4],
            "uploaded_at": row[5]}


def list_files(limit=50, path=None):
    conn = get_db(path)
    rows = conn.execute(
        "SELECT id, original_name, size, uploaded_at FROM files"
        " ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [{"id": r[0], "original_name": r[1], "size": r[2],
             "uploaded_at": r[3]} for r in rows]


def delete_file(file_id, path=None):
    conn = get_db(path)
    conn.execute("DELETE FROM downloads WHERE share_id IN"
                 " (SELECT id FROM shares WHERE file_id = ?)", (file_id,))
    conn.execute("DELETE FROM shares WHERE file_id = ?", (file_id,))
    conn.execute("DELETE FROM files WHERE id = ?", (file_id,))
    conn.commit()
    conn.close()


def add_share(file_id, token, expires_at, password_hash, download_once,
              created_at, path=None):
    conn = get_db(path)
    cur = conn.execute(
        "INSERT INTO shares (file_id, token, expires_at, password_hash,"
        " download_once, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (file_id, token, expires_at, password_hash, int(download_once),
         created_at))
    share_id = cur.lastrowid
    conn.commit()
    conn.close()
    return share_id


def get_share_by_token(token, path=None):
    conn = get_db(path)
    row = conn.execute(
        "SELECT id, file_id, token, expires_at, password_hash,"
        " download_once, downloads, created_at FROM shares WHERE token = ?",
        (token,)).fetchone()
    conn.close()
    if not row:
        return None
    return {"id": row[0], "file_id": row[1], "token": row[2],
            "expires_at": row[3], "password_hash": row[4],
            "download_once": bool(row[5]), "downloads": row[6],
            "created_at": row[7]}


def list_shares(limit=50, path=None):
    conn = get_db(path)
    rows = conn.execute(
        "SELECT s.id, s.file_id, f.original_name, s.token, s.expires_at,"
        " s.download_once, s.downloads, s.created_at,"
        " CASE WHEN s.password_hash IS NULL THEN 0 ELSE 1 END"
        " FROM shares s JOIN files f ON f.id = s.file_id"
        " ORDER BY s.id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [{"id": r[0], "file_id": r[1], "original_name": r[2], "token": r[3],
             "expires_at": r[4], "download_once": bool(r[5]),
             "downloads": r[6], "created_at": r[7],
             "password_protected": bool(r[8])} for r in rows]


def log_download(share_id, downloaded_at, note="", path=None):
    conn = get_db(path)
    conn.execute("UPDATE shares SET downloads = downloads + 1 WHERE id = ?",
                 (share_id,))
    conn.execute("INSERT INTO downloads (share_id, downloaded_at, note)"
                 " VALUES (?, ?, ?)", (share_id, downloaded_at, note))
    conn.commit()
    conn.close()


def list_downloads(limit=100, path=None):
    conn = get_db(path)
    rows = conn.execute(
        "SELECT d.id, d.share_id, f.original_name, s.token,"
        " d.downloaded_at, d.note FROM downloads d"
        " JOIN shares s ON s.id = d.share_id"
        " JOIN files f ON f.id = s.file_id"
        " ORDER BY d.id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [{"id": r[0], "share_id": r[1], "original_name": r[2],
             "token": r[3], "downloaded_at": r[4], "note": r[5]}
            for r in rows]
