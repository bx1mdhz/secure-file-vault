"""Tests for the Secure File Vault v1.

Uses a temp SQLite database — no real files are stored.
"""
import sys
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

sys.path.insert(0, str(Path(__file__).parent.parent))

import db as dbmod  # noqa: E402
import vault  # noqa: E402
from vault import VaultError  # noqa: E402


@pytest.fixture
def dbpath(tmp_path):
    return tmp_path / "test-vault.db"


@pytest.fixture
def stored(dbpath):
    file_id = vault.store_file("hello.txt", b"Hello, vault!\n", path=dbpath)
    return file_id, dbpath


def test_store_and_get_roundtrip(stored):
    file_id, dbpath = stored
    name, data = vault.get_file(file_id, path=dbpath)
    assert name == "hello.txt"
    assert data == b"Hello, vault!\n"


def test_ciphertext_is_not_plaintext(stored):
    file_id, dbpath = stored
    row = dbmod.get_file_row(file_id, path=dbpath)
    assert row["ciphertext"] != b"Hello, vault!\n"
    assert b"Hello" not in row["ciphertext"]


def test_each_file_gets_its_own_key(dbpath):
    a = vault.store_file("a.txt", b"same content", path=dbpath)
    b = vault.store_file("b.txt", b"same content", path=dbpath)
    key_a = dbmod.get_file_row(a, path=dbpath)["key"]
    key_b = dbmod.get_file_row(b, path=dbpath)["key"]
    assert key_a != key_b
    ct_a = dbmod.get_file_row(a, path=dbpath)["ciphertext"]
    ct_b = dbmod.get_file_row(b, path=dbpath)["ciphertext"]
    assert ct_a != ct_b  # same plaintext, different key + IV


def test_no_hardcoded_key_in_source():
    src = (Path(__file__).parent.parent / "vault.py").read_text()
    assert "generate_key()" in src
    assert "Fernet(b'" not in src and 'Fernet("' not in src


def test_share_and_download(stored):
    file_id, dbpath = stored
    share = vault.create_share(file_id, days_valid=7, path=dbpath)
    assert share["token"]
    assert len(share["token"]) >= 20
    name, data = vault.download_by_token(share["token"], path=dbpath)
    assert name == "hello.txt"
    assert data == b"Hello, vault!\n"


def test_download_is_logged(stored):
    file_id, dbpath = stored
    share = vault.create_share(file_id, days_valid=7, path=dbpath)
    vault.download_by_token(share["token"], note="127.0.0.1", path=dbpath)
    downloads = vault.list_downloads(path=dbpath)
    assert len(downloads) == 1
    assert downloads[0]["original_name"] == "hello.txt"
    assert downloads[0]["note"] == "127.0.0.1"


def test_unknown_token_rejected(dbpath):
    with pytest.raises(VaultError):
        vault.download_by_token("no-such-token", path=dbpath)


def test_password_required(stored):
    file_id, dbpath = stored
    share = vault.create_share(file_id, days_valid=7, password="secret123",
                               path=dbpath)
    with pytest.raises(VaultError):
        vault.download_by_token(share["token"], path=dbpath)
    with pytest.raises(VaultError):
        vault.download_by_token(share["token"], password="wrong", path=dbpath)
    name, _ = vault.download_by_token(share["token"], password="secret123",
                                      path=dbpath)
    assert name == "hello.txt"


def test_password_is_hashed_not_plaintext(stored):
    file_id, dbpath = stored
    vault.create_share(file_id, days_valid=7, password="secret123", path=dbpath)
    share = dbmod.get_share_by_token(
        vault.list_shares(path=dbpath)[0]["token"], path=dbpath)
    assert "secret123" not in (share["password_hash"] or "")


def test_expired_link_rejected(stored):
    file_id, dbpath = stored
    share = vault.create_share(file_id, days_valid=7, path=dbpath)
    # Force the expiry into the past.
    conn = dbmod.get_db(dbpath)
    conn.execute("UPDATE shares SET expires_at = '2000-01-01 00:00:00 UTC'"
                 " WHERE id = ?", (share["id"],))
    conn.commit()
    conn.close()
    with pytest.raises(VaultError, match="expired"):
        vault.download_by_token(share["token"], path=dbpath)


def test_download_once_blocks_second_download(stored):
    file_id, dbpath = stored
    share = vault.create_share(file_id, days_valid=7, download_once=True,
                               path=dbpath)
    vault.download_by_token(share["token"], path=dbpath)
    with pytest.raises(VaultError, match="already been used"):
        vault.download_by_token(share["token"], path=dbpath)


def test_no_expiry_link_works(stored):
    file_id, dbpath = stored
    share = vault.create_share(file_id, days_valid=0, path=dbpath)
    assert share["expires_at"] is None
    _, data = vault.download_by_token(share["token"], path=dbpath)
    assert data == b"Hello, vault!\n"


def test_tampered_ciphertext_fails(stored):
    file_id, dbpath = stored
    conn = dbmod.get_db(dbpath)
    row = conn.execute("SELECT ciphertext FROM files WHERE id = ?",
                       (file_id,)).fetchone()
    tampered = bytearray(row[0])
    tampered[-5] ^= 0xFF
    conn.execute("UPDATE files SET ciphertext = ? WHERE id = ?",
                 (bytes(tampered), file_id))
    conn.commit()
    conn.close()
    with pytest.raises(VaultError, match="corrupted"):
        vault.get_file(file_id, path=dbpath)


def test_delete_file_removes_shares(stored):
    file_id, dbpath = stored
    share = vault.create_share(file_id, days_valid=7, path=dbpath)
    vault.delete_file(file_id, path=dbpath)
    assert vault.list_files(path=dbpath) == []
    with pytest.raises(VaultError):
        vault.download_by_token(share["token"], path=dbpath)
    with pytest.raises(VaultError):
        vault.get_file(file_id, path=dbpath)


def test_share_unknown_file_rejected(dbpath):
    with pytest.raises(VaultError):
        vault.create_share(999, days_valid=7, path=dbpath)


def test_flask_upload_and_download(stored):
    file_id, dbpath = stored
    import app as appmod
    appmod.vault.list_files  # noqa: B018 - keep import used
    # Point the app at the temp db by monkeypatching dbmod default path.
    import db as app_db
    app_db.DB_PATH = dbpath
    client = appmod.app.test_client()
    resp = client.get("/admin")
    assert resp.status_code == 200
    assert b"hello.txt" in resp.data
    share = vault.create_share(file_id, days_valid=7, path=dbpath)
    resp = client.get(f"/s/{share['token']}")
    assert resp.status_code == 200
    assert resp.data == b"Hello, vault!\n"
    resp = client.get("/s/no-such-token")
    assert resp.status_code == 404
