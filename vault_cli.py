#!/usr/bin/env python3
"""Secure File Vault v1 — command-line interface.

Defensive / legal only. Only store and share files you own or have written
permission to share.
"""
import argparse
import sys
from pathlib import Path

import vault
from vault import VaultError


def cmd_upload(args):
    path = Path(args.file)
    if not path.is_file():
        print(f"Error: not a file: {path}", file=sys.stderr)
        return 2
    try:
        file_id = vault.store_file(path.name, path.read_bytes())
    except VaultError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    print(f"Uploaded and encrypted as file #{file_id} ({path.name}).")
    return 0


def cmd_list(args):
    files = vault.list_files()
    if not files:
        print("Vault is empty.")
        return 0
    for f in files:
        print(f"#{f['id']}  {f['original_name']}  ({f['size']} bytes)  {f['uploaded_at']}")
    return 0


def cmd_share(args):
    try:
        share = vault.create_share(args.file_id, days_valid=args.days,
                                   password=args.password,
                                   download_once=args.download_once)
    except VaultError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    print("Share link (keep it private — anyone with it can download):")
    print(f"  http://127.0.0.1:3131/s/{share['token']}")
    if share["expires_at"]:
        print(f"  Expires: {share['expires_at']}")
    if share["download_once"]:
        print("  Download-once: yes")
    if share["password_protected"]:
        print("  Password protected: yes")
    return 0


def cmd_download(args):
    try:
        name, data = vault.download_by_token(args.token, password=args.password,
                                             note="cli")
    except VaultError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    out = Path(args.output) if args.output else Path(name)
    out.write_bytes(data)
    print(f"Downloaded {len(data)} bytes to {out}")
    return 0


def cmd_admin(args):
    print("== Files ==")
    for f in vault.list_files():
        print(f"#{f['id']}  {f['original_name']}  ({f['size']} bytes)")
    print("\n== Shares ==")
    for s in vault.list_shares():
        print(f"#{s['id']}  file #{s['file_id']} ({s['original_name']})  "
              f"token={s['token'][:12]}...  downloads={s['downloads']}  "
              f"expires={s['expires_at'] or 'never'}  "
              f"once={s['download_once']}  password={s['password_protected']}")
    print("\n== Downloads ==")
    downloads = vault.list_downloads()
    if not downloads:
        print("(no downloads yet)")
    for d in downloads:
        print(f"#{d['id']}  {d['original_name']}  {d['downloaded_at']}  {d['note']}")
    return 0


def cmd_demo(args):
    from create_demo_vault import build_demo
    info = build_demo()
    print("Demo file stored in the vault:")
    print(f"  file #{info['file_id']}: {info['name']} ({info['size']} bytes)")
    print("Demo share link (7 days, no password):")
    print(f"  http://127.0.0.1:3131/s/{info['token']}")
    print("Start the web UI with: python app.py")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Secure File Vault — defensive only. Only share files "
                    "you own or have permission to share.")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("upload", help="Encrypt and store a file")
    p.add_argument("file", help="Path to the file to store")
    p.set_defaults(func=cmd_upload)

    p = sub.add_parser("list", help="List stored files")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("share", help="Create a share link for a file")
    p.add_argument("file_id", type=int)
    p.add_argument("--days", type=int, default=7,
                   help="Days until the link expires (0 = never, default: 7)")
    p.add_argument("--password", help="Optional password for the link")
    p.add_argument("--download-once", action="store_true",
                   help="Link works for one download only")
    p.set_defaults(func=cmd_share)

    p = sub.add_parser("download", help="Download a file through a share token")
    p.add_argument("token")
    p.add_argument("--password", help="Password, if the link has one")
    p.add_argument("--output", help="Where to save the downloaded file")
    p.set_defaults(func=cmd_download)

    p = sub.add_parser("admin", help="Show files, shares and download log")
    p.set_defaults(func=cmd_admin)

    p = sub.add_parser("demo", help="Store a demo file and create a share link")
    p.set_defaults(func=cmd_demo)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
