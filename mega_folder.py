"""
mega_folder.py — folder support for the Mega bot (v5 — maximum scheme hunt).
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


# ── Folder-specific error types ──────────────────────────────────────────────
class MegaFolderError(Exception):
    """Base class for folder problems."""


class MegaFolderBadKey(MegaFolderError):
    """The share key is missing or wrong."""


class MegaFolderMissing(MegaFolderError):
    """Mega says the folder does not exist / was removed."""


class MegaFolderTooBig(MegaFolderError):
    """Folder exceeds our safety limits."""


class MegaFolderDebugError(MegaFolderError):
    """Carries raw diagnostic data for the developer."""


class MegaFolderDebugBadKey(MegaFolderBadKey, MegaFolderDebugError):
    """Bad key + raw diagnostic data."""


# ── Tiny helpers for Mega's encryption format ────────────────────────────────

def _b64url_decode(text):
    text = text.replace("-", "+").replace("_", "/")
    text += "=" * (-len(text) % 4)
    return base64.b64decode(text)


def _b64url_encode(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _xor_halves(raw):
    """Mega's 'v2' keys are 32 bytes; the real AES key is the two halves XOR-ed."""
    return bytes(a ^ b for a, b in zip(raw[:16], raw[16:]))


def _folder_share_key(key_b64):
    raw = _b64url_decode(key_b64)
    return _xor_halves(raw) if len(raw) == 32 else raw


def _safe_filename(name):
    name = name.replace("\\", "/").rsplit("/", 1)[-1].strip()
    name = re.sub(r'[<>:"|?*\x00-\x1f]', "_", name)
    return name


# ── Talking to the Mega API anonymously (&n=<folder id> context) ─────────────

_thread_context = threading.local()
_original_post = requests.post


def _posting(url, *args, **kwargs):
    folder_id = getattr(_thread_context, "folder_id", None)
    if folder_id and "api.mega.co.nz" in str(url) and "n=" not in str(url):
        url = str(url) + ("&" if "?" in str(url) else "?") + f"n={folder_id}"
    return _original_post(url, *args, **kwargs)


requests.post = _posting


class _folder_context:
    def __init__(self, folder_id):
        self.folder_id = folder_id

    def __enter__(self):
        _thread_context.folder_id = self.folder_id
        return self

    def __exit__(self, *exc_info):
        _thread_context.folder_id = None
        return False


def _mega_error(code):
    if code == -9:
        return MegaFolderMissing("Mega says this folder does not exist (deleted, or link is incomplete).")
    if code == -11:
        return MegaFolderMissing("Mega refused access to this folder (it was removed or blocked).")
    if code in (-3, -4):
        return MegaFolderError("Mega is limiting us right now — please try again in a minute.")
    return MegaFolderError(f"Mega returned error code {code}.")


# ── The decryption detective: try EVERY known scheme, self-verify ────────────

def _decrypt_attributes(at_b64, key16, extra_keys=()):
    """Try to decrypt a node's attributes with the given AES keys, using both
    known block modes (ECB and CBC-with-key-as-IV). Returns the name or None."""
    keys = [key16] + list(extra_keys)
    try:
        at = _b64url_decode(at_b64)
    except Exception:
        return None
    if len(at) < 32 or len(at) % 16 != 0:
        return None
    for key in keys:
        for mode in ("ecb", "cbc"):
            try:
                if mode == "ecb":
                    plain = AES.new(key, AES.MODE_ECB).decrypt(at)
                else:
                    plain = AES.new(key, AES.MODE_CBC, key).decrypt(at)
                plain = plain[:-16]                        # last 16 bytes = MAC
                pad = plain[-1]
                if 0 < pad < 16:
                    plain = plain[:-pad]                   # strip padding
                plain = plain.rstrip(b"\x00").strip()
                data = json.loads(plain.decode("utf-8", "replace"))
                name = data.get("n")
                if isinstance(name, str) and name:
                    return name
            except Exception:
                continue
    return None


def _node_key_candidates(k_field, share_key_raw):
    """Yield (aes_key16, link_key_b64) guesses for one node's key — covering
    every key-hiding scheme Mega has used over the years. The caller verifies
    each guess by decrypting the file name (wrong schemes can never fake that)."""
    chosen = k_field
    for pair in k_field.split(","):
        if ":" in pair:
            chosen = pair.split(":", 1)[1]
            break
    try:
        raw = _b64url_decode(chosen)
    except Exception:
        return
    sk = share_key_raw[:16]
    if len(raw) == 16:
        # LEGACY generation: the 16 bytes are the AES key themselves.
        yield raw, _b64url_encode(raw)
        # (in case even legacy keys are XOR-hidden with the share key)
        xored = bytes(a ^ b for a, b in zip(raw, sk))
        yield xored, _b64url_encode(xored)
        dec = AES.new(sk, AES.MODE_ECB).decrypt(raw)
        yield dec, _b64url_encode(dec)
    elif len(raw) == 32:
        first, tail = raw[:16], raw[16:]
        # The 32 hidden bytes might relate to the real key in several ways:
        hidden = [
            raw,                                                    # plain
            bytes(a ^ b for a, b in zip(raw, sk + sk)),             # xor share key
            AES.new(sk, AES.MODE_ECB).decrypt(raw),                 # aes-ecb decrypt
        ]
        for data in hidden:
            # v2 rule: AES key = xor of the two halves
            yield _xor_halves(data), _b64url_encode(data)
            # alternative: AES key = simply the first half
            yield data[:16], _b64url_encode(data[:16])
        # alternative: only the first half was hidden, the tail rides along
        dec_first = AES.new(sk, AES.MODE_ECB).decrypt(first)
        yield _xor_halves(dec_first + tail), _b64url_encode(dec_first + tail)
        yield dec_first, _b64url_encode(dec_first)
        xor_first = bytes(a ^ b for a, b in zip(first, sk))
        yield _xor_halves(xor_first + tail), _b64url_encode(xor_first + tail)
        yield xor_first, _b64url_encode(xor_first)
        # last resort: maybe the tail is the real key
        yield tail, _b64url_encode(tail)


def _list_folder(folder_id, key_b64):
    """List everything inside the folder (files only), decoded."""
    share_key_raw = _folder_share_key(key_b64)
    share_key16 = share_key_raw[:16]
    variants = [
        ("A (n=url + p=body)", {"a": "f", "c": 1, "r": 1, "p": folder_id}),
        ("B (n=url only)",     {"a": "f", "c": 1, "r": 1}),
    ]
    nodes = None
    bodies = []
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
            bodies.append(f"{label}: {response.text[:400]}")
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
            bodies.append(f"{label}: FAILED {exc!r}")
    if not nodes:
        raise MegaFolderDebugError(
            "Could not read the folder's file list from Mega. Raw answers: "
            + " | ".join(bodies))
    file_nodes = [n for n in nodes if n.get("t") == 0]
    if not file_nodes:
        raise MegaFolderDebugError(
            f"Listing worked but the folder has NO file nodes inside it "
            f"({len(nodes)} nodes — all subfolders, no files). "
            f"Raw body: {bodies[0] if bodies else ''}")

    # Sanity check: the root folder's own name should decrypt with the URL key.
    root_name = None
    root_node = nodes[0] if nodes and nodes[0].get("t") == 1 else None
    if root_node and root_node.get("a"):
        root_name = _decrypt_attributes(root_node["a"], share_key16,
                                        extra_keys=(share_key_raw,))
    logger.info("Share-key sanity check: root folder name decoded = %r", root_name)

    prepared, decoded = [], 0
    for node in file_nodes:
        for key16, link_key in _node_key_candidates(node.get("k", ""), share_key_raw):
            name = _decrypt_attributes(node.get("a", ""), key16,
                                       extra_keys=(share_key16,))
            if name:
                decoded += 1
                prepared.append({
                    "handle": node["h"],
                    "link_key": link_key,
                    "name": name,
                    "size": int(node.get("s", 0) or 0),
                })
                break
    if decoded > 0:
        logger.info("🎉 Folder key scheme cracked — %d/%d files decoded.",
                    decoded, len(file_nodes))
        return prepared
    logger.info("No node could be decoded. First node raw data: %s",
                json.dumps(file_nodes[0])[:600])
    raise MegaFolderDebugBadKey(
        "Could not decode any file names with this key. "
        f"Root name decoded: {root_name!r} | Files: {len(file_nodes)}. "
        "First node raw data: " + json.dumps(file_nodes[0])[:600])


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
