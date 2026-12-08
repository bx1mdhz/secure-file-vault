#!/usr/bin/env python3
"""Build demo data for the Secure File Vault.

Stores a small sample text file (encrypted) and creates a 7-day share
link for it. Run: python create_demo_vault.py
"""
from vault import create_share, store_file

SAMPLE_NAME = "sample-note.txt"
SAMPLE_TEXT = """Secure File Vault — demo file
================================

Hello! This is a small sample file stored in the vault.

It was encrypted with its own Fernet key, generated at runtime.
The key lives only in the vault database — never in the file name.

Try the share link: it expires in 7 days.
"""


def build_demo():
    file_id = store_file(SAMPLE_NAME, SAMPLE_TEXT.encode("utf-8"))
    share = create_share(file_id, days_valid=7)
    return {"file_id": file_id, "name": SAMPLE_NAME,
            "size": len(SAMPLE_TEXT.encode("utf-8")),
            "token": share["token"]}


if __name__ == "__main__":
    info = build_demo()
    print(f"Demo file stored as #{info['file_id']}: {info['name']}")
    print(f"Share link: http://127.0.0.1:3131/s/{info['token']}")
