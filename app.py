#!/usr/bin/env python3
"""Secure File Vault v1 — Flask web UI.

Defensive / legal only. Only store and share files you own or have written
permission to share. Files are encrypted with a per-file Fernet key that is
generated at runtime and stored only in the SQLite database.
"""
import io

from flask import (Flask, abort, redirect, render_template, request,
                   send_file, url_for)

import db as dbmod
import vault
from vault import VaultError

app = Flask(__name__)
app.secret_key = "secure-file-vault-local-only-change-me"
app.config["MAX_CONTENT_LENGTH"] = vault.MAX_FILE_SIZE


@app.route("/", methods=["GET"])
def index():
    files = vault.list_files()
    shares = vault.list_shares()
    return render_template("index.html", files=files, shares=shares,
                           message=None, share_url=None)


@app.route("/upload", methods=["POST"])
def do_upload():
    uploaded = request.files.get("file")
    if not uploaded or not uploaded.filename:
        return render_template("index.html", files=vault.list_files(),
                               shares=vault.list_shares(),
                               message="Please choose a file to upload.",
                               share_url=None)
    try:
        file_id = vault.store_file(uploaded.filename, uploaded.read())
        message = f"File #{file_id} uploaded and encrypted."
    except VaultError as exc:
        message = f"Upload failed: {exc}"
    return render_template("index.html", files=vault.list_files(),
                           shares=vault.list_shares(), message=message,
                           share_url=None)


@app.route("/share", methods=["POST"])
def do_share():
    try:
        file_id = int(request.form.get("file_id", "0"))
    except ValueError:
        return redirect(url_for("index"))
    try:
        days = int(request.form.get("days_valid", "7"))
    except ValueError:
        days = 7
    password = request.form.get("password", "").strip() or None
    download_once = request.form.get("download_once") == "on"
    try:
        share = vault.create_share(file_id, days_valid=days,
                                   password=password,
                                   download_once=download_once)
        share_url = url_for("download", token=share["token"], _external=True)
        message = (f"Share link created for file #{file_id}"
                   + (f" — expires {share['expires_at']}." if share["expires_at"]
                      else " — no expiry."))
    except VaultError as exc:
        return render_template("index.html", files=vault.list_files(),
                               shares=vault.list_shares(),
                               message=f"Share failed: {exc}", share_url=None)
    return render_template("index.html", files=vault.list_files(),
                           shares=vault.list_shares(), message=message,
                           share_url=share_url)


@app.route("/s/<token>", methods=["GET", "POST"])
def download(token):
    share = dbmod.get_share_by_token(token)
    if not share:
        abort(404)
    password = request.form.get("password") if request.method == "POST" else None
    if share["password_hash"] and request.method != "POST":
        return render_template("share.html", token=token,
                               needs_password=True, message=None)
    try:
        name, data = vault.download_by_token(
            token, password=password, note=request.remote_addr or "")
    except VaultError as exc:
        return render_template("share.html", token=token,
                               needs_password=bool(share["password_hash"]),
                               message=str(exc))
    return send_file(io.BytesIO(data), as_attachment=True,
                     download_name=name)


@app.route("/admin", methods=["GET"])
def admin():
    return render_template("admin.html", files=vault.list_files(),
                           shares=vault.list_shares(),
                           downloads=vault.list_downloads())


@app.route("/delete/<int:file_id>", methods=["POST"])
def do_delete(file_id):
    try:
        vault.delete_file(file_id)
    except VaultError:
        pass
    return redirect(url_for("admin"))


if __name__ == "__main__":
    print("Secure File Vault v1 — http://127.0.0.1:3131")
    print("Defensive use only: only share files you own or have permission for.")
    app.run(host="127.0.0.1", port=3131, debug=False)
