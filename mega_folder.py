"""
mega_folder.py — folder support for the Mega bot (v2 — with detective logging).

WHY THIS FILE EXISTS
The mega.py library downloads single files only. This module adds the
missing piece for public FOLDER links:

  1. Parse the folder link  ->  folder ID + folder "share key".
  2. Ask Mega's API for the folder's file list. For anonymous folder access,
     Mega requires the URL parameter &n=<folder id> — we add it automatically.
  3. Everything inside is encrypted. We decrypt each file's name and key
     using the share key (trying Mega's known key-hiding schemes).
  4. For each file we build its own normal single-file link
     (https://mega.nz/#!id!key) and let mega.py's proven downloader do the
     actual download + decryption + integrity checking.
"""

import base64
import json
import logging
import os
import random
import re
import shutil
import threading
from pathlib import Path

import requests
from Crypto.Cipher import AES          # encryption lib (comes with mega.py/pyzipper)

from mega import Mega
from mega.errors import RequestError

logger = logging.getLogger("mega-folder")

API_URL = "https://g.api.mega.co.nz/cs"

FOLDER_LINK_RE = re.compile(
    r"(?:mega(?:\.co)?\.nz|mega\.io)/(?:#F!|folder/)"
    r"([A-Za-z0-9_-]{8})(?:!|#)([A-Za-z0-9_-]{8,64})",
    re.IGNORECASE,
)


# ── Folder-specific error types (bot.py turns these into friendly messages) ──
class MegaFolderError(Exception):
    """Base class for folder problems."""


class MegaFolderBadKey(MegaFolderError):
    """The share key is missing or wrong."""


class MegaFolderMissing(MegaFolderError):
    """Mega says the folder does not exist / was removed."""


class MegaFolderTooBig(MegaFolderError):
    """Folder exceeds our safety limits (too many files / too much data)."""


# ── Tiny helpers for Mega's encryption format ────────────────────────────────

def _b64url_decode(text):
    text = text.replace("-", "+").replace("_", "/")
    text += "=" * (-len(text) % 4)
    return base64.b64decode(text)


def _b64url_encode(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _xor_halves(raw):
    """Mega's 'v2' keys are 32 bytes; the real key is the two halves XOR-ed."""
    return bytes(a ^ b for a, b in zip(raw[:16], raw[16:]))


def _folder_share_key(key_b64):
    raw = _b64url_decode(key_b64)
    return _xor_halves(raw) if len(raw) == 32 else raw


def _safe_filename(name):
    name = name.replace("\\", "/").rsplit("/", 1)[-1].strip()
    name = re.sub(r'[<>:"|?*\x00-\x1f]', "_", name)
    return name


# ── Talking to the Mega API anonymously ──────────────────────────────────────
# For anonymous folder access, Mega requires '&n=<folder id>' on every API
# call. We add it automatically, but ONLY for calls made by the folder code
# (a thread-local flag), so normal single-file downloads are never touched.

_thread_context = threading.local()
_original_post = requests.post


def _posting(url, *args, **kwargs):
    folder_id = getattr(_thread_context, "folder_id", None)
    if folder_id and "api.mega.co.nz" in str(url) and "n=" not in str(url):
        url = str(url) + ("&" if "?" in str(url) else "?") + f"n={folder_id}"
    return _original_post(url, *args, **kwargs)


# Install the wrapper once (it only acts when a folder context is active).
requests.post = _posting


class _folder_context:
    """Usage:  with _folder_context(folder_id):  ...api calls..."""

    def __init__(self, folder_id):
        self.folder_id = folder_id

    def __enter__(self):
        _thread_context.folder_id = self.folder_id
        return self

    def __exit__(self, *exc_info):
        _thread_context.folder_id = None
        return False


def _mega_error(code):
    """Turn Mega's numeric error codes into friendly exceptions."""
    if code == -9:
        return MegaFolderMissing("Mega says this folder does not exist (deleted, or link is incomplete).")
    if code == -11:
        return MegaFolderMissing("Mega refused access to this folder (it was removed or blocked).")
    if code in (-3, -4):
        return MegaFolderError("Mega is limiting us right now — please try again in a minute.")
    return MegaFolderError(f"Mega returned error code {code}.")


def _decrypt_node_key(k_field, folder_id, share_key, mode):
    """Decrypt one node's hidden key. The k field can look like
    'someHandle:encryptedKey' (possibly several, comma-separated)."""
    chosen = None
    for pair in k_field.split(","):
        if ":" not in pair:
            continue
        handle, key_b64 = pair.split(":", 1)
        if handle == folder_id:          # the entry encrypted with OUR key
            chosen = key_b64
            break
        if chosen is None:
            chosen = key_b64
    raw = _b64url_decode(chosen if chosen is not None else k_field)
    if mode == "aes":                     # Mega's known key-hiding schemes:
        raw = AES.new(share_key, AES.MODE_ECB).decrypt(raw)
    else:                                 # "xor"
        raw = bytes(b ^ share_key[i % len(share_key)] for i, b in enumerate(raw))
    return raw                            # 16 bytes (old) or 32 bytes (new)


def _decrypt_name(at_b64, key16):
    """Decrypt a file's attributes (the name is the 'n' field)."""
    plain = AES.new(key16, AES.MODE_ECB).decrypt(_b64url_decode(at_b64))
    plain = plain[:-16]                                   # last 16 bytes = MAC
    pad = plain[-1]
    if 0 < pad < 16:
        plain = plain[:-pad]                              # strip padding
    plain = plain.rstrip(b"\x00").strip()
    data = json.loads(plain.decode("utf-8", "replace"))
    return data.get("n", "")


def _list_folder(folder_id, key_b64):
    """List everything inside the folder (files only), decrypted.
    Mega hides keys two different ways depending on folder age — we try both
    and keep whichever successfully decrypts file names."""
    share_key = _folder_share_key(key_b64)
    variants = [
        ("A (n=url + p=body)", {"a": "f", "c": 1, "r": 1, "p": folder_id}),
        ("B (n=url only)",     {"a": "f", "c": 1, "r": 1}),
    ]
    nodes = None
    for label, payload in variants:
        try:
            with _folder_context(folder_id):
                response = requests.post(
                    f"{API_URL}?id={random.randint(10**6, 10**9)}",
                    data=json.dumps([payload]),
                    timeout=(30, 60),
                )
            logger.info("Folder listing %s -> HTTP %s | body: %s",
                        label, response.status_code, response.text[:400])
            result = response.json()[0]
            if isinstance(result, int):
                logger.info("Folder listing %s -> Mega error code: %s", label, result)
                continue
            nodes = result.get("f") or []
            logger.info("Folder listing %s -> %d nodes returned", label, len(nodes))
            if nodes:
                break
        except Exception as exc:
            logger.info("Folder listing %s -> failed: %r", label, exc)
    if not nodes:
        raise MegaFolderError(
            "Could not read the folder's file list from Mega (empty or unexpected "
            "answer). Try again in a minute, or send /cancel.")
    file_nodes = [n for n in nodes if n.get("t") == 0]
    if not file_nodes:
        raise MegaFolderError("That folder has no files inside it (only empty subfolders?).")

    for mode in ("xor", "aes"):
        prepared, decoded = [], 0
        for node in file_nodes:
            try:
                raw = _decrypt_node_key(node.get("k", ""), folder_id, share_key, mode)
                key16 = _xor_halves(raw) if len(raw) == 32 else raw
                if len(key16) != 16:
                    continue
                name = _decrypt_name(node.get("a", ""), key16)
                if not name:
                    continue
                decoded += 1
                prepared.append({
                    "handle": node["h"],
                    "link_key": _b64url_encode(raw),
                    "name": name,
                    "size": int(node.get("s", 0) or 0),
                })
            except Exception as exc:
                logger.info("Name decrypt failed [%s] for node %s: %r",
                            mode, node.get("h"), exc)
        if decoded > 0:
            logger.info("Folder key accepted using '%s' mode — %d/%d names decoded.",
                        mode, decoded, len(file_nodes))
            return prepared
    logger.info("Could not decrypt any names. First node raw data: %s",
                json.dumps(file_nodes[0])[:500])
    raise MegaFolderBadKey(
        "Could not decrypt any file names with this key — the key looks wrong.")


def _new_client():
    mega = Mega()
    email = os.getenv("MEGA_EMAIL") or None
    password = os.getenv("MEGA_PASSWORD") or None
    if email and password:
        return mega.login(email, password)
    return mega.login()                      # anonymous session


# ── The main entry point used by bot.py ──────────────────────────────────────

def download_folder_sync(folder_id, key_b64, dest_dir, max_files=100, max_total_mb=1500):
    """Download EVERY file from a public Mega folder into dest_dir.
    Returns (list_of_paths, list_of_notes)."""
    if not key_b64:
        raise MegaFolderBadKey("This folder link has no key (the part after #).")
    folder_id, key_b64 = folder_id.strip(), key_b64.strip()
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)

    files = _list_folder(folder_id, key_b64)
    if len(files) > max_files:
        raise MegaFolderTooBig(f"folder contains {len(files)} files (limit: {max_files})")
    total_mb = sum(f["size"] for f in files) / 1048576
    if total_mb > max_total_mb:
        raise MegaFolderTooBig(f"folder holds {total_mb:.0f} MB in total (limit: {max_total_mb} MB)")
    logger.info("Folder %s: %d file(s), %.1f MB total — starting downloads…",
                folder_id, len(files), total_mb)

    client = _new_client()
    paths, notes = [], []
    seen = set()
    for index, info in enumerate(files, start=1):
        raw_name = _safe_filename(info["name"]) or f"mega_file_{info['handle']}"
        base, ext = os.path.splitext(raw_name)
        final_name, bump = raw_name, 1
        while final_name.lower() in seen:          # avoid two files with one name
            final_name = f"{base}_{bump}{ext}"
            bump += 1
        seen.add(final_name.lower())

        # Build a normal single-file link for this file, then let mega.py do
        # the download with its proven decrypt + integrity-check code.
        link = f"https://mega.nz/#!{info['handle']}!{info['link_key']}"
        staging = dest / f"_part_{index:03d}"
        staging.mkdir(parents=True, exist_ok=True)
        try:
            logger.info("[%d/%d] Folder: downloading %s (%.1f MB)…",
                        index, len(files), final_name, info["size"] / 1048576)
            with _folder_context(folder_id):
                try:
                    client.download_url(link, dest_path=str(staging), progress=False)
                except RequestError:
                    # Retry once with the folder context flag — some Mega
                    # answers need it, some don't.
                    client.download_url(link, dest_path=str(staging), progress=False)
            downloaded = [p for p in staging.iterdir() if p.is_file()]
            if not downloaded:
                raise RuntimeError("download produced no file")
            final_path = dest / final_name
            if final_path.exists():
                final_path.unlink()
            downloaded[0].rename(final_path)
            if final_path.stat().st_size <= 0:
                raise RuntimeError("empty download")
            paths.append(final_path)
        except Exception as exc:
            logger.warning("Folder file %s failed: %s", final_name, exc)
            notes.append(f"⚠️ Could not download {final_name}: {exc}")
        finally:
            shutil.rmtree(staging, ignore_errors=True)

    if not paths:
        raise MegaFolderError("None of the folder's files could be downloaded.")
    return paths, notes
