# Secure File Vault v1

**Upload a file, encrypt it, share it with a link that expires.**

A defensive Python tool for sharing files safely. Every uploaded file is
encrypted with Fernet (AES-128-CBC + HMAC) using a key generated per-file
at runtime — the key is never hardcoded and never put in the file name, it
lives only in the SQLite database. Share links are random unguessable
tokens with an expiry date, an optional password, and a download-once
option. Every download is logged and shown on the admin page.

> ⚠️ **Legal warning — read this first.**
> Only store and share files **you own** or have **written permission**
> to share. Never use this tool to share someone else's private files.
> This tool contains no exploit code and no attack features.

## How it works

1. **Upload** — the file is encrypted with a fresh random Fernet key.
   The ciphertext and the key are stored in `vault.db` only.
2. **Share** — create a link `/s/<random-token>` with:
   - an expiry date (default 7 days, 0 = never),
   - an optional password (stored as a PBKDF2 hash, never in plain text),
   - an optional download-once limit.
3. **Download** — the link checks expiry, password and the download-once
   limit, then decrypts and serves the file. The download is logged.
4. **Admin** — see all files, all links, and who downloaded what and when.

## Run it

```bash
cd secure-file-vault
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
# Open http://127.0.0.1:3131
```

## CLI

```bash
python vault_cli.py upload /path/to/file.pdf
python vault_cli.py list
python vault_cli.py share 1 --days 3 --password secret123 --download-once
python vault_cli.py download <token> --password secret123 --output file.pdf
python vault_cli.py admin
python vault_cli.py demo        # store a demo file + create a share link
```

## Files

| File | What it does |
|---|---|
| `app.py` | Flask web UI (upload, share, download, admin) |
| `vault_cli.py` | Command-line interface |
| `vault.py` | Fernet encryption, share links, expiry/password/once logic |
| `db.py` | SQLite store (`vault.db`): files, shares, download log |
| `templates/`, `static/` | Web UI |
| `tests/test_vault.py` | Unit tests (pytest) |
| `create_demo_vault.py` | Stores a small sample text file + share link |

## Test it (no real files needed)

```bash
pip install pytest
pytest -q
```

## Security notes

- Keys are generated with `Fernet.generate_key()` at upload time — there is
  no master key and no hardcoded key anywhere in this project.
- If `vault.db` is lost, the files in it cannot be decrypted. Back it up
  like any important file.
- This is a v1 tool for personal / school use, not a production file host:
  it has no user accounts and the admin page has no login. Run it on your
  own machine only.

## License

MIT — Mohamed Kadim, 2026. Defensive use only.

---

![Signature — KADIM Mohamed](static/signature.svg)

**BY: KADIM Mohamed**
