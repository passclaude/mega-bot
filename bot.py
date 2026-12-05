"""
mega_folder.py — v8.0

MEGA access for the Telegram bot. Works WITHOUT any MEGA account:
it uses MEGA's public-folder API only.

* Normal folder links (https://mega.nz/folder/HANDLE#KEY) open immediately.
  The KEY in the link IS the root folder's key.
* Child keys are decrypted step by step while walking the tree:
    - file nodes:   key = encrypted_key XOR parent_folder_key
    - folder nodes: key = AES-ECB-decrypt(encrypted_key, parent_folder_key)
* Password-protected links: MEGA stores the real share key encrypted with a
  key derived from the password (PBKDF2-HMAC-SHA512, 100000 iterations) and
  puts the salt in the link. We detect those links, and every password guess
  is validated by decrypting the folder name. A password is requested ONLY
  for such links — never for normal ones.

Used by bot.py:  open_link(), download_file(), public_file_link()
"""

import base64
import hashlib
import json
import logging
import os
import re

import httpx
from Crypto.Cipher import AES

log = logging.getLogger("mega_folder")

API_URL = "https://g.api.mega.co.nz/cs"
PBKDF2_ITERATIONS = 100000

MEGA_ERRORS = {
    -1: "MEGA internal error",
    -2: "MEGA rejected the request",
    -3: "MEGA is busy — please try again in a minute",
    -4: "MEGA rate limit reached — wait a minute",
    -5: "download failed on MEGA side",
    -6: "too many connections — try again shortly",
    -9: "link not found (wrong handle or folder deleted)",
    -11: "access denied",
}


class MegaError(Exception):
    """Any MEGA problem."""


class MegaPasswordRequired(MegaError):
    """Password-protected folder and no password was given."""


class MegaWrongPassword(MegaError):
    """A password was given but it did not unlock the folder."""


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------

def b64url_decode(s):
    s = s.replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4))


def b64url_encode(b):
    return base64.b64encode(b).decode("ascii").rstrip("=").replace("+", "-").replace("/", "_")


def xor_with_key(data, key):
    """XOR data with key, repeating the key if data is longer."""
    return bytes(c ^ key[i % len(key)] for i, c in enumerate(data))


def _xor_same(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def aes_ecb_decrypt(key, data):
    return AES.new(key, AES.MODE_ECB).decrypt(data)


def aes_cbc_decrypt(key, data):
    """MEGA attributes are AES-CBC with an all-zero IV."""
    return AES.new(key, AES.MODE_CBC, b"\x00" * 16).decrypt(data)


# ---------------------------------------------------------------------------
# MEGA API
# ---------------------------------------------------------------------------

_seq = 0


async def _api(payload, folder_handle=None):
    """One MEGA API call. Raises MegaError on API error codes."""
    global _seq
    _seq += 1
    url = "%s?id=%d" % (API_URL, _seq)
    if folder_handle:
        url += "&n=" + folder_handle
    async with httpx.AsyncClient(timeout=60.0) as client:
        resp = await client.post(url, json=[payload])
        resp.raise_for_status()
        data = resp.json()
    if isinstance(data, list):
        if data and isinstance(data[0], int):
            raise MegaError(MEGA_ERRORS.get(data[0], "MEGA error %d" % data[0]))
        data = data[0] if data else {}
    if isinstance(data, int):
        raise MegaError(MEGA_ERRORS.get(data, "MEGA error %d" % data))
    return data


# ---------------------------------------------------------------------------
# link parsing
# ---------------------------------------------------------------------------

_LINK_RE = re.compile(
    r"mega(?:\.nz|\.io)/"
    r"(?:file/(?P<fh>[A-Za-z0-9_-]{8})#(?P<fk>[A-Za-z0-9_-]+)"
    r"|folder/(?P<th>[A-Za-z0-9_-]{8})#(?P<tk>[A-Za-z0-9_-]+)"
    r"|#!(?P<ofh>[A-Za-z0-9_-]{8})!(?P<ofk>[A-Za-z0-9_-]+)"
    r"|#F!(?P<tfh>[A-Za-z0-9_-]{8})!(?P<tfk>[A-Za-z0-9_-]+))",
    re.IGNORECASE,
)


def _parse_link(text):
    """Finds the first MEGA link inside *text*.
    Returns (is_file_link, handle, key_parts) or None."""
    m = _LINK_RE.search(text)
    if not m:
        return None
    is_file = bool(m.group("fh") or m.group("ofh"))
    handle = m.group("fh") or m.group("ofh") or m.group("th") or m.group("tfh")
    key_first = m.group("fk") or m.group("ofk") or m.group("tk") or m.group("tfk") or ""
    key_parts = [key_first] if key_first else []
    # password-protected links can carry extra '#salt' / '!tag' segments
    tail = text[m.end():]
    while tail[:1] in ("#", "!"):
        t = re.match(r"[A-Za-z0-9_-]+", tail[1:])
        if not t:
            break
        key_parts.append(t.group(0))
        tail = tail[1 + t.end():]
    return is_file, handle, key_parts


# ---------------------------------------------------------------------------
# crypto / node handling
# ---------------------------------------------------------------------------

def _decrypt_attrs(attr_b64, key):
    """Decrypt a node's 'a' attribute. Returns the dict, or None."""
    if not attr_b64 or not key or len(key) not in (16, 24, 32):
        return None
    try:
        data = b64url_decode(attr_b64)
    except Exception:
        return None
    if not data or len(data) % 16:
        return None
    try:
        plain = aes_cbc_decrypt(key, data)
    except Exception:
        return None
    text = plain.decode("utf-8", "ignore")
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        obj = json.loads(text[start:end + 1])
    except Exception:
        return None
    return obj if isinstance(obj, dict) else None


def _attr_name(attr_b64, key):
    obj = _decrypt_attrs(attr_b64, key)
    if obj and isinstance(obj.get("n"), str) and obj["n"]:
        return obj["n"]
    return None


def _file_aes_iv(stored):
    """File content key/IV. 32-byte keys keep the 2nd half XORed."""
    if len(stored) == 32:
        aes_key = stored[:16]
        iv = _xor_same(stored[16:], stored[:16])
    else:
        aes_key = stored[:16]
        iv = bytes([stored[0], stored[2]]) * 8
    return aes_key, iv


def _enc_candidates(k_field):
    out = []
    if not k_field:
        return out
    for part in k_field.split("/"):
        piece = part.split(":")[-1]
        try:
            out.append(b64url_decode(piece))
        except Exception:
            continue
    return out


def _recover_key(enc_list, parent_key, attr_b64):
    """Try the known MEGA child-key schemes (XOR for files, AES-ECB for
    folders) and keep the candidate whose attributes decrypt correctly."""
    tried = []
    for enc in enc_list:
        if not enc or len(enc) % 16:
            continue
        tried.append(xor_with_key(enc, parent_key))
        try:
            tried.append(aes_ecb_decrypt(parent_key, enc))
        except Exception:
            pass
    for cand in tried:
        if len(cand) >= 16 and _decrypt_attrs(attr_b64, cand[:16]) is not None:
            return cand
    return None


def _find_root(nodes, handle):
    handles = {n.get("h") for n in nodes}
    for n in nodes:
        if n.get("t") == 2:
            return n
    for n in nodes:
        if n.get("h") == handle:
            return n
    for n in nodes:
        if n.get("p") not in handles:
            return n
    return nodes[0]


def _collect_files(nodes, root, root_key):
    """Walk the whole tree, return every file found (subfolders included)."""
    children = {}
    for n in nodes:
        if n is root:
            continue
        children.setdefault(n.get("p"), []).append(n)

    files = []
    skipped = 0
    stack = [(root, root_key, "")]
    while stack:
        parent, pkey, prefix = stack.pop()
        for n in children.get(parent.get("h"), ()):
            t = n.get("t")
            attr_b64 = n.get("a", "")
            key = _recover_key(_enc_candidates(n.get("k", "")), pkey, attr_b64)
            if key is None:
                skipped += 1
                continue
            if t == 1:  # subfolder -> walk deeper
                name = _attr_name(attr_b64, key) or "folder"
                stack.append((n, key[:16], prefix + name + "/"))
            elif t == 0:  # file
                aes_key, iv = _file_aes_iv(key)
                name = _attr_name(attr_b64, aes_key) or n.get("h", "file")
                files.append({
                    "handle": n.get("h"),
                    "name": name,
                    "path": prefix + name,
                    "size": int(n.get("s") or 0),
                    "aes_key": aes_key,
                    "iv": iv,
                    "key_stored": key,
                })
    if skipped:
        log.warning("skipped %d node(s) that could not be decrypted", skipped)
    return files


def _password_root_key(key_parts, root_attr, password):
    """Derive the real share key from the password (PBKDF2-HMAC-SHA512,
    100000 iterations) trying the known link layouts. Every guess is
    validated by decrypting the root folder's attributes."""
    decoded = []
    for part in key_parts:
        try:
            decoded.append(b64url_decode(part))
        except Exception:
            pass
    blobs = []
    if decoded:
        blobs.append(decoded[0])
        joined = b"".join(decoded)
        if joined not in blobs:
            blobs.append(joined)
    pw = password.encode("utf-8")
    for blob in blobs:
        if len(blob) < 32:
            continue
        offs = range(0, len(blob) - 15, 16)
        for salt_off in offs:
            salt = blob[salt_off:salt_off + 16]
            dk = hashlib.pbkdf2_hmac("sha512", pw, salt,
                                     PBKDF2_ITERATIONS, dklen=32)
            for enc_off in offs:
                if enc_off == salt_off:
                    continue
                enc = blob[enc_off:enc_off + 16]
                for aes_key in (dk[:16], dk):
                    try:
                        cand = aes_ecb_decrypt(aes_key, enc)
                    except Exception:
                        continue
                    if _decrypt_attrs(root_attr, cand) is not None:
                        return cand
    return None


# ---------------------------------------------------------------------------
# public functions used by bot.py
# ---------------------------------------------------------------------------

async def open_link(text, password=None):
    """Open a MEGA folder or file link. Raises MegaPasswordRequired when a
    password is needed and none was given."""
    parsed = _parse_link(text)
    if not parsed:
        raise MegaError("Please send a MEGA link like https://mega.nz/folder/xxxx#yyyy")
    is_file, handle, key_parts = parsed

    if is_file:
        return await _open_file_link(handle, key_parts[0] if key_parts else "")

    if not key_parts:
        raise MegaError("The folder link is missing its key (the part after '#').")

    raw = await _api({"a": "f", "c": 1, "r": 1}, folder_handle=handle)
    nodes = raw.get("f") or []
    if not nodes:
        raise MegaError("Folder not found — is the link complete and still alive?")
    root = _find_root(nodes, handle)
    root_attr = root.get("a", "")

    root_key = None
    try:
        plain = b64url_decode(key_parts[0])
    except Exception:
        plain = b""
    if len(plain) == 16 and _decrypt_attrs(root_attr, plain) is not None:
        root_key = plain  # normal, non-protected folder link -> open instantly
    elif password:
        root_key = _password_root_key(key_parts, root_attr, password)
        if root_key is None:
            raise MegaWrongPassword("Wrong password — the folder stayed locked.")
    else:
        log.info("folder %s is password-protected", handle)
        raise MegaPasswordRequired("This folder is password-protected.")

    files = _collect_files(nodes, root, root_key)
    name = _attr_name(root_attr, root_key) or ("folder_" + handle)
    return {"type": "folder", "handle": handle, "folder_handle": handle,
            "name": name, "files": files}


async def _open_file_link(handle, key_b64):
    if not key_b64:
        raise MegaError("The file link is missing its key.")
    try:
        stored = b64url_decode(key_b64)
    except Exception:
        stored = b""
    if len(stored) not in (16, 32):
        raise MegaError("Could not read the file key from the link.")
    aes_key, iv = _file_aes_iv(stored)
    raw = await _api({"a": "g", "p": handle})
    url = raw.get("g") if isinstance(raw, dict) else None
    if not url:
        raise MegaError("MEGA did not return a download URL for this file.")
    size = int(raw.get("s") or 0)
    name = _attr_name(raw.get("at", ""), aes_key) or ("file_" + handle)
    return {"type": "file", "handle": handle, "folder_handle": None,
            "name": name,
            "files": [{"handle": handle, "name": name, "path": name,
                       "size": size, "aes_key": aes_key, "iv": iv,
                       "key_stored": stored}]}


async def download_file(entry, folder_handle, dest_path):
    """Download one unlocked file and decrypt it on the fly into dest_path.
    (Chunk MACs are not verified — fine for this use case.)"""
    raw = await _api({"a": "g", "p": entry["handle"]}, folder_handle=folder_handle)
    url = raw.get("g")
    if not url:
        raise MegaError("MEGA gave no download URL for %s" % entry.get("name"))
    total = int(raw.get("s") or entry.get("size") or 0)

    cipher = AES.new(entry["aes_key"], AES.MODE_CBC, entry["iv"])
    timeout = httpx.Timeout(30.0, read=600.0)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
        async with client.stream("GET", url) as resp:
            resp.raise_for_status()
            leftover = b""
            with open(dest_path, "wb") as out:
                async for chunk in resp.aiter_bytes(262144):
                    if not chunk:
                        continue
                    leftover += chunk
                    usable = len(leftover) - (len(leftover) % 16)
                    if usable:
                        out.write(cipher.decrypt(leftover[:usable]))
                        leftover = leftover[usable:]
                if leftover:
                    pad = (16 - len(leftover) % 16) % 16
                    out.write(cipher.decrypt(leftover + b"\x00" * pad))
    if total and os.path.exists(dest_path) and os.path.getsize(dest_path) > total:
        os.truncate(dest_path, total)
    return dest_path


def public_file_link(entry):
    """Permanent mega.nz/file link — used when a file is too big for Telegram."""
    return "https://mega.nz/file/%s#%s" % (entry["handle"],
                                           b64url_encode(entry["key_stored"]))
