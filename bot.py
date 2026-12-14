"""
mega_folder.py — MEGA public link helper for bot.py (v8.6)

This file does the MEGA work for the bot. No MEGA account is needed.
It opens public file links and public folder links, and it downloads the
files with the keys from the link.

Needs: requests, pycryptodome
"""

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import random
import re
import struct

import requests
from Crypto.Cipher import AES
from Crypto.Util import Counter

API_URL = "https://g.api.mega.co.nz/cs"
TIMEOUT = 60
READ_CHUNK = 1 << 20          # 1 MB

log = logging.getLogger("mega")


class MegaError(Exception):
    """A problem the user can read (bad link, deleted folder, ...)."""


class MegaPasswordRequired(MegaError):
    """The link is password-protected and no password was given."""


class MegaWrongPassword(MegaError):
    """The password does not open this link."""


_API_ERRORS = {
    -1: "MEGA returned an internal error. Try again.",
    -2: "MEGA rejected the request (bad argument).",
    -3: "MEGA is out of quota for now. Try again later.",
    -4: "MEGA rate limit hit. Wait a minute and try again.",
    -6: "Too many connections to MEGA. Try again in a minute.",
    -9: "The folder or file does not exist. The link may be deleted.",
    -11: "The link needs a password.",
    -15: "The link is blocked.",
    -16: "The link used too much bandwidth. Try again later.",
    -17: "MEGA blocked this request. Try again later.",
    -18: "MEGA closed the connection. Try again.",
}


def _api_error_text(code):
    return _API_ERRORS.get(code, "MEGA error %s" % code)


# --------------------------------------------------------------------------
# base64 and byte helpers
# --------------------------------------------------------------------------

def _b64d(text):
    text = text.replace("-", "+").replace("_", "/").replace(",", "")
    text += "=" * (-len(text) % 4)
    try:
        return base64.b64decode(text)
    except Exception:
        raise MegaError("The link key is not valid base64. Check the link.")


def _b64e(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _words(data):
    if len(data) % 4:
        raise MegaError("The link key has a bad length. Check the link.")
    return struct.unpack(">%dI" % (len(data) // 4), data)


def _bytes(words):
    return struct.pack(">%dI" % len(words), *words)


def _file_key(raw):
    """Make the AES key and the nonce from a public file key."""
    w = _words(raw)
    if len(w) == 8:
        aes = _bytes([w[i] ^ w[i + 4] for i in range(4)])
        nonce = (w[4], w[5])
    elif len(w) == 4:
        aes = raw
        nonce = (0, 0)
    else:
        raise MegaError("The file key has a bad length. Check the link.")
    return {"aes": aes, "nonce": nonce, "raw": raw}


def _folder_key(raw):
    """Make the 16-byte AES key of a folder from the key in the link."""
    w = _words(raw)
    if len(w) == 8:
        return _bytes([w[i] ^ w[i + 4] for i in range(4)])
    if len(w) == 4:
        return raw
    raise MegaError("The folder key has a bad length. Check the link.")


def _decrypt_node_key(encrypted, folder_key):
    """Undo the MEGA-ECB step that hides a node key."""
    return AES.new(folder_key, AES.MODE_ECB).decrypt(encrypted)


def _decrypt_attrs(attr_b64, aes_key):
    """Turn the 'a' field of a node into a dict with the name."""
    try:
        raw = _b64d(attr_b64)
    except MegaError:
        return {}
    if not raw or len(raw) % 16:
        return {}
    plain = AES.new(aes_key, AES.MODE_CBC, iv=b"\0" * 16).decrypt(raw)
    plain = plain.rstrip(b"\0")
    if plain[:4] != b"MEGA":
        return {}
    try:
        return json.loads(plain[4:].decode("utf-8", "replace"))
    except ValueError:
        return {}


# --------------------------------------------------------------------------
# link parsing
# --------------------------------------------------------------------------

_PW_RE = re.compile(r"#P!([A-Za-z0-9_\-=]+)")
_NEW_RE = re.compile(r"mega(?:\.co)?\.nz/(folder|file)/([A-Za-z0-9_-]+)#([A-Za-z0-9_-]+)")
_OLD_FOLDER_RE = re.compile(r"mega(?:\.co)?\.nz/#F!([A-Za-z0-9_-]+)!([A-Za-z0-9_-]+)")
_OLD_FILE_RE = re.compile(r"mega(?:\.co)?\.nz/#!([A-Za-z0-9_-]+)!([A-Za-z0-9_-]+)")


def _parse_link(link):
    text = (link or "").strip()
    m = _PW_RE.search(text)
    if m:
        return {"pw": m.group(1)}
    m = _NEW_RE.search(text)
    if m:
        return {"type": m.group(1), "handle": m.group(2), "key": m.group(3)}
    m = _OLD_FOLDER_RE.search(text)
    if m:
        return {"type": "folder", "handle": m.group(1), "key": m.group(2)}
    m = _OLD_FILE_RE.search(text)
    if m:
        return {"type": "file", "handle": m.group(1), "key": m.group(2)}
    return None


def _decrypt_password_link(data_b64, password):
    """Open a '#P!' link. Returns (handle, key bytes, is_folder)."""
    data = _b64d(data_b64)
    if len(data) < 2:
        raise MegaError("This password link is broken. Ask for a new link.")
    algorithm = data[0]
    is_folder = data[1] == 0
    enc_len = 16 if is_folder else 32
    if len(data) < 2 + 6 + 32 + enc_len + 32:
        raise MegaError("This password link is broken. Ask for a new link.")
    handle_raw = data[2:8]
    salt = data[8:40]
    enc_key = data[40:40 + enc_len]
    mac = data[40 + enc_len:40 + enc_len + 32]
    signed = data[:40 + enc_len]

    derived = hashlib.pbkdf2_hmac("sha512", password.encode("utf-8"), salt, 100000, 64)
    if algorithm == 1:                      # old MEGA clients
        calc = hmac.new(signed, derived[32:64], hashlib.sha256).digest()
    elif algorithm == 2:                    # current MEGA clients
        calc = hmac.new(derived[32:64], signed, hashlib.sha256).digest()
    else:
        raise MegaError("This password link uses a new method. Ask for a normal link.")
    if not hmac.compare_digest(calc, mac):
        raise MegaWrongPassword("Wrong password for this link.")

    key = bytes(a ^ b for a, b in zip(enc_key, derived[:enc_len]))
    return _b64e(handle_raw), key, is_folder


# --------------------------------------------------------------------------
# MEGA API
# --------------------------------------------------------------------------

def _api(payload, folder_handle=None):
    params = {"id": str(random.randint(1, 2 ** 31 - 1))}
    if folder_handle:
        params["n"] = folder_handle
    try:
        resp = requests.post(API_URL, params=params, json=payload, timeout=TIMEOUT)
        resp.raise_for_status()
        data = resp.json()
    except requests.RequestException as exc:
        raise MegaError("Cannot reach MEGA right now (%s)." % exc.__class__.__name__)
    except ValueError:
        raise MegaError("MEGA sent a reply I cannot read. Try again.")
    if isinstance(data, int):
        if data == -11:
            raise MegaPasswordRequired("MEGA wants a password for this link.")
        raise MegaError(_api_error_text(data))
    if not isinstance(data, list):
        raise MegaError("MEGA sent an unexpected reply. Try again.")
    if not data:
        raise MegaError("MEGA could not find this link. Check that the link is complete.")
    if isinstance(data[0], int) and data[0] < 0:
        code = data[0]
        if code == -11:
            raise MegaPasswordRequired("MEGA wants a password for this link.")
        raise MegaError(_api_error_text(code))
    return data


def _list_folder(handle):
    data = _api([{"a": "f", "c": 1, "r": 1, "ca": 1}], folder_handle=handle)
    if not data or not isinstance(data[0], dict) or not isinstance(data[0].get("f"), list):
        raise MegaError("MEGA did not send the folder list. Check the link.")
    return data[0]["f"]


def _node_key_string(raw_key_field, handle):
    """The 'k' field can hold one key or several keys, split by '/'."""
    if not isinstance(raw_key_field, str):
        return None
    for part in raw_key_field.split("/"):
        node_handle, sep, key = part.partition(":")
        if sep and (node_handle == handle or not handle):
            return key
    first = raw_key_field.split("/", 1)[0]
    _owner, sep, key = first.partition(":")
    return key if sep and key else None


def _file_info_from_link(handle, key_b64):
    data = _api([{"a": "g", "g": 1, "p": handle}])
    if not data or not isinstance(data[0], dict) or "g" not in data[0]:
        raise MegaError("MEGA will not give this file. The link may be broken.")
    info = data[0]
    key = _file_key(_b64d(key_b64))
    attrs = _decrypt_attrs(info.get("at"), key["aes"])
    return {
        "name": attrs.get("n") or handle,
        "size": int(info.get("s") or 0),
        "path": attrs.get("n") or handle,
        "h": handle,
        "key": key,
        "url": info["g"],
        "public": True,
    }


def _folder_files(handle, key_b64):
    folder_key = _folder_key(_b64d(key_b64))
    raw_nodes = _list_folder(handle)

    nodes = {}
    for raw in raw_nodes:
        if not isinstance(raw, dict) or not raw.get("h"):
            continue
        node = {
            "h": raw["h"],
            "p": raw.get("p"),
            "t": int(raw.get("t") or 0),
            "s": int(raw.get("s") or 0),
            "name": None,
            "key": None,
        }
        key_str = _node_key_string(raw.get("k"), raw["h"])
        if key_str:
            try:
                plain = _decrypt_node_key(_b64d(key_str), folder_key)
                if len(plain) == 32:
                    node["key"] = _file_key(plain)
                else:
                    node["folder_key"] = plain
                node["name"] = (_decrypt_attrs(raw.get("a"), node["key"]["aes"] if node["key"] else plain)
                                .get("n"))
            except MegaError:
                pass
        if not node["name"]:
            node["name"] = raw["h"]
        nodes[node["h"]] = node

    def full_path(node):
        parts = [node["name"]]
        parent = nodes.get(node.get("p"))
        seen = 0
        while parent is not None and seen < 32:
            parts.append(parent["name"])
            parent = nodes.get(parent.get("p"))
            seen += 1
        return "/".join(reversed(parts))

    files = []
    for node in nodes.values():
        if node["t"] != 0 or not node.get("key"):
            continue
        files.append({
            "name": node["name"],
            "path": full_path(node),
            "size": node["s"],
            "h": node["h"],
            "key": node["key"],
            "folder_handle": handle,
            "folder_key": key_b64,
            "public": False,
        })
    files.sort(key=lambda f: (f["path"] or "").lower())
    return files


# --------------------------------------------------------------------------
# public functions used by bot.py
# --------------------------------------------------------------------------

def _open_link_sync(link, password=None):
    parsed = _parse_link(link)
    if parsed is None:
        raise MegaError("That is not a MEGA link. Send https://mega.nz/folder/... or /file/...")
    if "pw" in parsed:
        if not password:
            raise MegaPasswordRequired("This link has a password.")
        handle, key, is_folder = _decrypt_password_link(parsed["pw"], password)
        parsed = {"type": "folder" if is_folder else "file",
                  "handle": handle, "key": _b64e(key)}

    if parsed["type"] == "file":
        f = _file_info_from_link(parsed["handle"], parsed["key"])
        return {"name": f["name"], "files": [f], "folder_handle": None}

    files = _folder_files(parsed["handle"], parsed["key"])
    return {"name": "MEGA folder", "files": files, "folder_handle": parsed["handle"]}


async def open_link(link, password=None):
    """Open a public link. Returns name, files and the folder handle."""
    return await asyncio.to_thread(_open_link_sync, link, password)


def _download_sync(f, folder_handle, tmp_path):
    key = f["key"]
    if f.get("url"):
        url = f["url"]
    else:
        payload = {"a": "g", "g": 1, "n": f["h"]}
        data = _api([payload], folder_handle=folder_handle)
        if not data or not isinstance(data[0], dict) or "g" not in data[0]:
            raise MegaError("MEGA will not give this file. Try again.")
        url = data[0]["g"]

    counter = Counter.new(128, initial_value=((key["nonce"][0] << 32) + key["nonce"][1]) << 64)
    aes = AES.new(key["aes"], AES.MODE_CTR, counter=counter)

    try:
        resp = requests.get(url, stream=True, timeout=TIMEOUT)
        resp.raise_for_status()
    except requests.RequestException as exc:
        raise MegaError("Download from MEGA failed (%s)." % exc.__class__.__name__)

    left = b""
    written = 0
    with open(tmp_path, "wb") as out:
        while True:
            part = resp.raw.read(READ_CHUNK)
            if not part:
                break
            left += part
            whole = len(left) - (len(left) % 16)
            if whole:
                out.write(aes.decrypt(left[:whole]))
                written += whole
                left = left[whole:]
        if left:
            out.write(aes.decrypt(left))
            written += len(left)

    expected = int(f.get("size") or 0)
    if expected and written != expected:
        raise MegaError("Download stopped early (%d of %d bytes)." % (written, expected))
    return written


async def download_file(f, folder_handle, tmp_path):
    """Download one file from the folder list and decrypt it to tmp_path."""
    await asyncio.to_thread(_download_sync, f, folder_handle, tmp_path)


def public_file_link(f):
    """A mega.nz link to this one file (used for files over 49 MB)."""
    if f.get("folder_handle"):
        return "https://mega.nz/folder/%s#%s/file/%s" % (
            f["folder_handle"], f["folder_key"], f["h"])
    return "https://mega.nz/file/%s#%s" % (f["h"], _b64e(f["key"]["raw"]))


def _debug_sync(link):
    lines = ["link: %s" % link]
    parsed = _parse_link(link)
    if parsed is None:
        lines.append("result: this is NOT a MEGA link I can read")
        return "\n".join(lines)
    if "pw" in parsed:
        lines.append("result: password link (#P!). Send the password with the link.")
        return "\n".join(lines)

    lines.append("type: %s" % parsed["type"])
    lines.append("handle: %s" % parsed["handle"])
    key_bytes = _b64d(parsed["key"])
    lines.append("key length: %d bytes" % len(key_bytes))

    try:
        if parsed["type"] == "file":
            info = _file_info_from_link(parsed["handle"], parsed["key"])
            lines.append("name: %s" % info["name"])
            lines.append("size: %d bytes" % info["size"])
        else:
            raw_nodes = _list_folder(parsed["handle"])
            lines.append("nodes: %d" % len(raw_nodes))
            files = _folder_files(parsed["handle"], parsed["key"])
            lines.append("files: %d" % len(files))
            for f in files[:10]:
                lines.append("  - %s (%.1f MB)" % (f["path"], f["size"] / 1048576.0))
            for raw in raw_nodes[:5]:
                lines.append("  raw: h=%s t=%s s=%s" % (raw.get("h"), raw.get("t"), raw.get("s")))
    except MegaError as exc:
        lines.append("result: ERROR %s" % exc)
    else:
        lines.append("result: link opens fine")
    return "\n".join(lines)


async def debug_link(link):
    """Text report for /debug — shows what MEGA answers for this link."""
    return await asyncio.to_thread(_debug_sync, link)
