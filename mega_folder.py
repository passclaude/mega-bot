"""
mega_folder.py — v7
- Normal folders open INSTANTLY with the key in the link (no password asked).
- Password is requested ONLY when MEGA marks the folder as protected (`pad` in response).
- Protected folders: two-step unlock (get pad -> PBKDF2 key -> re-request).
- Downloads files (including from subfolders) and decrypts them.
"""

import base64
import hashlib
import json
import re
import time

import aiohttp

try:
    from Crypto.Cipher import AES            # pycryptodome
    from Crypto.Util import Counter
except ImportError:
    from Cryptodome.Cipher import AES        # pycryptodomex
    from Cryptodome.Util import Counter

API_URL = "https://g.api.mega.co.nz/cs"

MEGA_ERRORS = {
    -1: "MEGA internal error", -2: "bad request", -3: "busy, try again",
    -4: "rate limited — wait a few minutes", -5: "download failed",
    -6: "too many connections", -7: "invalid payload", -8: "blocked/removed",
    -9: "not found — link may be deleted", -11: "over quota",
    -12: "temporarily unavailable", -13: "timed out", -14: "bad key / wrong password",
}

class MegaError(Exception):
    def __init__(self, code_or_msg):
        if isinstance(code_or_msg, int):
            msg = MEGA_ERRORS.get(code_or_msg, f"MEGA API error {code_or_msg}")
            self.code = code_or_msg
        else:
            msg = str(code_or_msg)
            self.code = None
        super().__init__(msg)

# ---------- base64url ----------
def b64d(s):
    if isinstance(s, str):
        s = s.encode()
    s = s.replace(b"-", b"+").replace(b"_", b"/")
    return base64.b64decode(s + b"=" * (-len(s) % 4))

def b64e(b):
    return base64.b64encode(b).decode().replace("+", "-").replace("/", "_").rstrip("=")

# ---------- AES ----------
def aes_ecb_decrypt(data, key):
    return AES.new(key, AES.MODE_ECB).decrypt(data)

def aes_cbc_decrypt(data, key, iv=b"\0" * 16):
    return AES.new(key, AES.MODE_CBC, iv).decrypt(data)

def unmerge_file_key(k):
    # MEGA stores 32-byte file keys as (first_half XOR second_half) || second_half
    a, b = k[:16], k[16:32]
    return bytes(x ^ y for x, y in zip(a, b)) + b

def decrypt_attr(attr_b64, key16):
    """Decrypt a node's `a` attribute -> its name (or None)."""
    if not attr_b64:
        return None
    try:
        plain = aes_cbc_decrypt(b64d(attr_b64), key16).rstrip(b"\x00")
        arr = json.loads(plain.decode("utf-8", "ignore"))
        if isinstance(arr, list) and arr:
            return str(arr[0])
    except Exception:
        pass
    return None

# ---------- link parsing ----------
_LINK_RE = re.compile(
    r"mega\.(?:nz|io)/(?:(folder|file)/([A-Za-z0-9_-]+)#([A-Za-z0-9_-]+)"
    r"|#(F|)!([A-Za-z0-9_-]+)!([A-Za-z0-9_-]+))")

def parse_mega_link(url):
    """-> (kind, handle, key_str); kind = 'folder' or 'file'"""
    url = (url or "").strip()
    m = _LINK_RE.search(url)
    if not m:
        raise MegaError("That doesn't look like a MEGA link — send the full link (it must contain #).")
    if m.group(1):
        return m.group(1), m.group(2), m.group(3)
    return ("folder" if m.group(4) == "F" else "file"), m.group(5), m.group(6)

# ---------- low-level API ----------
_seq = [int(time.time() * 1000) % 1000000]
def _seq_next():
    _seq[0] += 1
    return _seq[0]

async def _api(session, body, extra_params=None):
    params = {"id": str(_seq_next())}
    if extra_params:
        params.update(extra_params)
    async with session.post(API_URL, json=body, params=params) as r:
        resp = await r.json(content_type=None)
    if isinstance(resp, int):
        raise MegaError(resp)
    if not isinstance(resp, list) or not resp:
        raise MegaError("unexpected MEGA response")
    res = resp[0]
    if isinstance(res, int):
        raise MegaError(res)
    return res

# ---------- tree decryption ----------
def _try_tree(nodes, share_key):
    """Try to decrypt the whole node list with share_key.
    Returns nodes with _name/_key, or None if the key is wrong."""
    keys, result, remaining = {}, [], list(nodes)
    for _ in range(4):                       # parents come first; retries for safety
        progressed = False
        still = []
        for node in remaining:
            k = node.get("k")
            if not isinstance(k, str) or ":" not in k or not node.get("h"):
                continue
            prefix, enc_b64 = k.split(":", 1)
            try:
                enc = b64d(enc_b64)
            except Exception:
                continue
            dec = aes_ecb_decrypt(enc, keys.get(prefix, share_key))
            if len(dec) == 32:
                dec = unmerge_file_key(dec)          # files: unpack XOR format first
            name = decrypt_attr(node.get("a"), dec[:16])
            if name is None:
                still.append(node)
                continue
            keys[node["h"]] = dec
            n = dict(node)
            n["_name"], n["_key"] = name, dec
            result.append(n)
            progressed = True
        remaining = still
        if not remaining or not progressed:
            break
    return result if result else None

def _folder_ok(handle, share_key_str, tree, used_password, folder_password=None):
    files = []
    for n in tree:
        if n.get("t") == 0 and n.get("_name"):
            files.append({"h": n["h"], "name": n["_name"],
                          "size": int(n.get("s", 0)), "key": n["_key"]})
    files.sort(key=lambda f: f["name"].lower())
    out = {"status": "ok", "kind": "folder", "handle": handle,
           "share_key": share_key_str, "used_password": used_password, "files": files}
    if folder_password:
        out["folder_password"] = folder_password
    return out

# ---------- public API ----------
async def open_mega(url):
    """Open a MEGA link WITHOUT a password (normal folders unlock instantly)."""
    kind, handle, key_str = parse_mega_link(url)
    if kind == "file":
        return await _open_file_link(handle, key_str)
    key = b64d(key_str)
    async with aiohttp.ClientSession() as s:
        try:
            data = await _api(s, [{"a": "f", "c": 1, "r": 1}], {"n": handle})
        except MegaError:
            data = await _api(s, [{"a": "f", "c": 1, "r": 1, "p": key_str}], {"n": handle})
        tree = _try_tree(data.get("f", []), key)
        if tree:
            return _folder_ok(handle, key_str, tree, False)      # <- no password asked
        pad = data.get("pad")
        if not pad:                                              # ask server for the password data
            try:
                data = await _api(s, [{"a": "f", "c": 1, "r": 1, "p": key_str}], {"n": handle})
                pad = data.get("pad")
            except MegaError:
                pad = None
        if pad:
            return {"status": "need_password", "kind": "folder",
                    "url": url, "handle": handle, "pad": pad}
        return {"status": "error",
                "message": "MEGA rejected this link — the key looks wrong or the link is dead."}

def _password_keys(password, pad_b64):
    pw = password.encode("utf-8")
    outs = []
    try:
        pad_bytes = b64d(pad_b64)
        for dklen in (16, 32):
            outs.append(hashlib.pbkdf2_hmac("sha512", pw, pad_bytes, 100_000, dklen=dklen))
    except Exception:
        pass
    for dklen in (16, 32):   # also try the raw string as salt
        outs.append(hashlib.pbkdf2_hmac("sha512", pw, pad_b64.encode(), 100_000, dklen=dklen))
    return outs

async def open_mega_with_password(url, password):
    """Two-step unlock for password-protected folders."""
    kind, handle, key_str = parse_mega_link(url)
    async with aiohttp.ClientSession() as s:
        data = await _api(s, [{"a": "f", "c": 1, "r": 1, "p": key_str}], {"n": handle})
        tree = _try_tree(data.get("f", []), b64d(key_str))
        if tree:                       # wasn't actually protected
            return _folder_ok(handle, key_str, tree, False)
        pad = data.get("pad")
        if not pad:
            return {"status": "error", "message": "This folder doesn't use a password — send the link again."}
        for pw_key in _password_keys(password, pad):
            p_b64 = b64e(pw_key)
            try:
                data2 = await _api(s, [{"a": "f", "c": 1, "r": 1, "p": p_b64}], {"n": handle})
            except MegaError:
                continue
            cands = [pw_key]
            for entry in (data2.get("ok") or []):     # server may return wrapped share keys
                try:
                    cands.append(aes_ecb_decrypt(b64d(entry["k"]), pw_key))
                except Exception:
                    pass
            for cand in cands:
                tree = _try_tree(data2.get("f", []), cand)
                if tree:
                    return _folder_ok(handle, p_b64, tree, True, password)
        return {"status": "error", "message": "Wrong password for this folder — try again."}

async def _open_file_link(handle, key_str):
    key = unmerge_file_key(b64d(key_str))
    async with aiohttp.ClientSession() as s:
        data = await _api(s, [{"a": "g", "p": handle}])
    if "g" not in data:
        raise MegaError("MEGA did not return a download URL")
    name = decrypt_attr(data.get("at"), key[:16]) or "mega_file"
    return {"status": "ok", "kind": "file", "handle": handle,
            "files": [{"h": handle, "name": name, "size": int(data.get("s", 0)),
                       "key": key, "url": data["g"]}]}

async def download_file(entry, folder_handle=None, p_param=None, dest_path, progress_cb=None):
    """Download + decrypt one file. entry needs 'h', 'key' (and optional 'url')."""
    key = entry["key"]
    async with aiohttp.ClientSession() as s:
        if entry.get("url"):
            url, total = entry["url"], entry.get("size", 0)
        else:
            if folder_handle:
                q = {"n": folder_handle}
                if p_param:
                    q["p"] = p_param
                data = await _api(s, [{"a": "g", "n": entry["h"]}], q)
            else:
                data = await _api(s, [{"a": "g", "p": entry["h"]}])
            if "g" not in data:
                raise MegaError(data if isinstance(data, int) else "no download URL")
            url, total = data["g"], int(data.get("s", 0))
        ctr = Counter.new(128, initial_value=int.from_bytes(key[16:24], "big") << 64)
        cipher = AES.new(key[:16], AES.MODE_CTR, counter=ctr)
        done, last = 0, [0.0]
        timeout = aiohttp.ClientTimeout(total=None, sock_connect=30, sock_read=300)
        async with s.get(url, timeout=timeout) as r:
            r.raise_for_status()
            with open(dest_path, "wb") as f:
                async for chunk in r.content.iter_chunked(1024 * 1024):
                    f.write(cipher.decrypt(chunk))
                    done += len(chunk)
                    if progress_cb and time.time() - last[0] > 5:
                        last[0] = time.time()
                        progress_cb(done, total)
    return total
