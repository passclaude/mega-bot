"""
mega_folder.py — v8.4

MEGA access for the Telegram bot. Works WITHOUT any MEGA account.

v8.4 fixes (why your last folder failed):
* STRICT key checking. Before, a wrong key could "pass" the check by
  randomly decrypting to an empty {} — you got broken files named like
  'e451GazC', and password-protected folders never asked for a password.
* The 'cr' share chain is now read correctly. Folder keys are 16 bytes,
  FILE keys are 32 bytes — the old code skipped all 32-byte ones, so
  files inside re-shared sub-folders could never be decrypted (that was
  your "3144 node(s) could not be decrypted"). The chain is now followed
  up to 50 levels deep instead of 3.
* Password links: the derived key is also tried directly as share key.
* download_file: removed a cache bug where ONE failed file blocked every
  remaining file of the folder. Failures are now written to the log.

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
    """Decrypt a node's 'a' attribute into a dict, or None.
    Tries AES-CBC (zero IV, the MEGA standard) first, then ECB as fallback."""
    if not attr_b64 or not key or len(key) not in (16, 24, 32):
        return None
    try:
        data = b64url_decode(attr_b64)
    except Exception:
        return None
    if not data or len(data) % 16:
        return None
    for mode in ("cbc", "ecb"):
        try:
            if mode == "cbc":
                plain = aes_cbc_decrypt(key, data)
            else:
                plain = aes_ecb_decrypt(key, data)
        except Exception:
            continue
        text = plain.decode("utf-8", "ignore")
        start = text.find("{")
        end = text.rfind("}")
        if start < 0 or end <= start:
            continue
        try:
            obj = json.loads(text[start:end + 1])
        except Exception:
            continue
        if isinstance(obj, dict):
            return obj
    return None


def _attrs_valid(attr_b64, key):
    """NEW in v8.4: strict key check.
    A key only counts as correct when the attributes decrypt into REAL
    MEGA attributes (a dict containing a non-empty file/folder name).
    This stops wrong keys that accidentally decrypt to '{}'."""
    obj = _decrypt_attrs(attr_b64, key)
    if isinstance(obj, dict) and isinstance(obj.get("n"), str) and obj["n"]:
        return obj
    return None


def _attr_name(attr_b64, key):
    obj = _decrypt_attrs(attr_b64, key)
    if obj and isinstance(obj.get("n"), str) and obj["n"]:
        return obj["n"]
    return None


def _file_aes_iv(stored):
    """Content key/IV from the stored file key.
    32-byte keys: the second half is stored XORed with the AES key."""
    aes_key = stored[:16]
    if len(stored) == 32:
        iv = _xor_same(stored[16:], stored[:16])
    else:
        # old 128-bit keys: IV = [k0, k2, k0, k2] as 32-bit words
        iv = stored[0:4] + stored[8:12] + stored[0:4] + stored[8:12]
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


def _recover_key(enc_list, parent_keys, attr_b64):
    """Try XOR and AES-ECB with every candidate parent key; a key only
    counts as recovered when the node's attributes decrypt into real
    MEGA attributes (with a name)."""
    for enc in enc_list:
        if not enc or len(enc) not in (16, 32):
            continue
        for pk in parent_keys:
            if not pk or len(pk) not in (16, 24, 32):
                continue
            candidates = [xor_with_key(enc, pk)]
            try:
                candidates.append(aes_ecb_decrypt(pk, enc))
            except Exception:
                pass
            for cand in candidates:
                if len(cand) >= 16 and _attrs_valid(attr_b64, cand[:16]):
                    return cand
    return None


def _password_seed_keys(key_parts, password):
    """All plausible share-key candidates derived from the password
    (PBKDF2-HMAC-SHA512, 100000 iterations; MEGA puts the salt in the link)."""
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
    seeds = []
    for blob in blobs:
        if len(blob) < 32:
            continue
        offs = list(range(0, len(blob) - 15, 16))
        for salt_off in offs:
            salt = blob[salt_off:salt_off + 16]
            dk = hashlib.pbkdf2_hmac("sha512", pw, salt,
                                     PBKDF2_ITERATIONS, dklen=32)
            # v8.4: some links use the derived key directly
            seeds.append(dk[:16])
            seeds.append(dk)
            for enc_off in offs:
                if enc_off == salt_off:
                    continue
                enc = blob[enc_off:enc_off + 16]
                try:
                    seeds.append(aes_ecb_decrypt(dk[:16], enc))
                except Exception:
                    pass
                try:
                    seeds.append(aes_ecb_decrypt(dk, enc))
                except Exception:
                    pass
    return seeds


def _cr_triples(raw):
    """NEW in v8.4: read the 'cr' share chain from the response.
    Each entry is [shareHandle, nodeHandle, encKey] — encKey is the node's
    key, AES-ECB-encrypted with the share key of shareHandle.
    Folder keys are 16 bytes, FILE keys are 32 bytes."""
    out = []
    cr = raw.get("cr") if isinstance(raw, dict) else None
    if isinstance(cr, list):
        for item in cr:
            if (isinstance(item, (list, tuple)) and len(item) >= 3
                    and all(isinstance(x, str) for x in item[:3])):
                out.append((item[0], item[1], item[2]))
    return out


def _resolve_cr_keys(raw, nodes, folder_handle, seed_keys):
    """NEW in v8.4: decrypt the 'cr' chain to a fixpoint (deep nesting OK).
    Returns ({nodeHandle: keyBytes}, {shareHandle: shareKeyBytes})."""
    by_h = {n.get("h"): n for n in nodes}
    triples = _cr_triples(raw)
    share_keys, all_keys = {}, []
    for sk in (seed_keys or []):
        if sk and len(sk) >= 16:
            share_keys.setdefault(folder_handle, sk[:16])
            if sk[:16] not in all_keys:
                all_keys.append(sk[:16])
    resolved = {}

    for _ in range(50):                      # nesting-depth guard
        progress = False
        for parent, child, enc in triples:
            if child in resolved:
                continue
            node = by_h.get(child)
            if node is None:
                continue
            try:
                enc_b = b64url_decode(enc)
            except Exception:
                continue
            if len(enc_b) not in (16, 32):
                continue
            sks = [share_keys[parent]] if parent in share_keys else all_keys
            for sk in sks:
                try:
                    cand = aes_ecb_decrypt(sk, enc_b)
                except Exception:
                    continue
                if _attrs_valid(node.get("a") or "", cand[:16]):
                    resolved[child] = cand
                    if node.get("t") in (1, 2):   # a folder that is itself a share
                        share_keys[child] = cand[:16]
                        if cand[:16] not in all_keys:
                            all_keys.append(cand[:16])
                    progress = True
                    break
        if not progress:
            break
    return resolved, share_keys


def _try_unlock(nodes, seeds, handle, cr_resolved=None, share_keys=None):
    """Self-validating walk: recover every node key we can, starting from
    the seed keys and the keys recovered from the 'cr' share chain."""
    cr_resolved = cr_resolved or {}
    share_keys = share_keys or {}

    key_pool = [s for s in seeds if s and len(s) in (16, 24, 32)]
    for v in share_keys.values():
        if v not in key_pool:
            key_pool.append(v)

    by_h = {n.get("h"): n for n in nodes}
    pending = [n for n in nodes if n.get("t") in (0, 1, 2)]
    resolved = {}          # node handle -> key bytes (validated via attrs)
    files = []
    name_debug = []

    for _ in range(32):    # tree-depth guard (breaks early when stuck)
        progress = False
        remaining = []
        for n in pending:
            attrs = n.get("a") or ""
            encs = _enc_candidates(n.get("k") or "")
            key = cr_resolved.get(n.get("h"))    # already validated

            # a) k entries that name a share we hold the key for
            if key is None:
                for part in (n.get("k") or "").split("/"):
                    if ":" not in part:
                        continue
                    sh, kb64 = part.split(":", 1)
                    sk = share_keys.get(sh)
                    if sk is None:
                        continue
                    try:
                        cand = aes_ecb_decrypt(sk, b64url_decode(kb64))
                    except Exception:
                        continue
                    if len(cand) in (16, 32) and _attrs_valid(attrs, cand[:16]):
                        key = cand
                        break

            # b) the node's key may BE one of the seed keys (the share root)
            if key is None:
                for sk in key_pool:
                    if n.get("t") == 0 and len(sk) == 32 and _attrs_valid(attrs, sk[:16]):
                        key = sk
                        break
                    if _attrs_valid(attrs, sk[:16]):
                        key = sk[:16]
                        break

            # c) decrypt the node's k with its parent's key and/or all keys
            if key is None:
                parent_keys = []
                pk = resolved.get(n.get("p"))
                if pk is not None:
                    parent_keys.append(pk)
                parent_keys.extend(key_pool)
                key = _recover_key(encs, parent_keys, attrs)

            if key is None:
                remaining.append(n)
                continue

            resolved[n.get("h")] = key
            if n.get("t") == 0:
                aes_key, iv = _file_aes_iv(key)
                obj = _attrs_valid(attrs, aes_key)
                name = obj["n"] if obj else None
                if name is None:
                    name = n.get("h", "file")
                    if len(name_debug) < 3:
                        name_debug.append((n.get("h"), obj))
                files.append({
                    "handle": n.get("h"),
                    "name": name,
                    "size": int(n.get("s") or 0),
                    "aes_key": aes_key,
                    "iv": iv,
                    "key_stored": key,
                })
            progress = True

        pending = remaining
        if not progress or not pending:
            break

    if not resolved:
        return None

    if name_debug:
        log.info("MEGA DEBUG file-name fallback in %s (first 3): %r",
                 handle, name_debug)

    # folder names (for nicer file paths) + the root folder name
    folder_names = {}
    for h, key in resolved.items():
        n = by_h.get(h)
        if n is not None and n.get("t") == 1:
            nm = _attr_name(n.get("a") or "", key[:16])
            if nm:
                folder_names[h] = nm

    root_name = None
    for n in nodes:
        if n.get("t") in (1, 2) and n.get("p") not in by_h:
            k = resolved.get(n.get("h"))
            if k is not None:
                root_name = _attr_name(n.get("a") or "", k[:16]) or root_name
            break

    # attach subfolder paths to file names (cosmetic)
    for f in files:
        n = by_h.get(f["handle"])
        parts = []
        seen = set()
        cur = n
        while cur is not None:
            p = cur.get("p")
            if not p or p in seen or p not in folder_names:
                break
            seen.add(p)
            parts.append(folder_names[p])
            cur = by_h.get(p)
        f["path"] = ("/".join(reversed(parts)) + "/" + f["name"]) if parts else f["name"]

    if pending:
        log.info("folder %s: %d node(s) could not be decrypted", handle, len(pending))

    return {"name": root_name or ("folder_" + handle), "files": files}


def _debug_dump(handle, raw, nodes):
    """Dump the response structure to the logs for diagnosis."""
    try:
        keys = list(raw.keys()) if isinstance(raw, dict) else str(type(raw))
        log.info("MEGA DEBUG folder=%s response-keys=%s nodes=%d",
                 handle, keys, len(nodes))
        for n in nodes[:12]:
            log.info("MEGA DEBUG node h=%s p=%s t=%s s=%s k=%r a=%r",
                     n.get("h"), n.get("p"), n.get("t"), n.get("s"),
                     (n.get("k") or "")[:40], (n.get("a") or "")[:24])
    except Exception:
        log.exception("MEGA DEBUG dump failed")


# ---------------------------------------------------------------------------
# download-URL request variants
# ---------------------------------------------------------------------------

_G_CACHE = {}   # folder handle -> ("OK", body, use_url_n)


def _g_attempts(entry, folder_handle):
    node = entry["handle"]
    share = folder_handle
    attempts = []
    if share:
        attempts.append(({"a": "g", "p": share, "n": node}, False))
        attempts.append(({"a": "g", "n": node}, True))
        attempts.append(({"a": "g", "p": node}, True))
        attempts.append(({"a": "g", "p": node, "n": share}, False))
        attempts.append(({"a": "g", "p": share, "n": node}, True))
    else:
        attempts.append(({"a": "g", "p": node}, False))
    cached = _G_CACHE.get(share)
    if cached is not None and cached[0] == "OK":
        attempts.insert(0, (cached[1], cached[2]))
    seen = set()
    out = []
    for body, use_url in attempts:
        key = json.dumps(body, sort_keys=True) + "|" + str(use_url)
        if key in seen:
            continue
        seen.add(key)
        out.append((body, use_url))
    return out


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

    # 1) normal folder link: the key after '#' unlocks the tree directly
    seeds = []
    try:
        plain = b64url_decode(key_parts[0])
        if len(plain) in (16, 32):
            seeds.append(plain)
    except Exception:
        pass

    # v8.4: follow the 'cr' share chain (nested shares, 16+32 byte keys)
    cr_resolved, share_keys = _resolve_cr_keys(raw, nodes, handle, seeds)
    info = _try_unlock(nodes, seeds, handle, cr_resolved, share_keys)
    if info is not None:
        return {"type": "folder", "handle": handle, "folder_handle": handle,
                "name": info["name"], "files": info["files"]}

    # 2) nothing decrypted -> really password-protected: derive keys
    if password:
        pw_seeds = _password_seed_keys(key_parts, password)
        cr_resolved, share_keys = _resolve_cr_keys(raw, nodes, handle, pw_seeds)
        info = _try_unlock(nodes, pw_seeds, handle, cr_resolved, share_keys)
        if info is not None:
            return {"type": "folder", "handle": handle, "folder_handle": handle,
                    "name": info["name"], "files": info["files"]}
        raise MegaWrongPassword("Wrong password — the folder stayed locked.")

    log.info("folder %s: nothing decrypted with the link key (%d nodes, %d cr triples)",
             handle, len(nodes), len(_cr_triples(raw)))
    _debug_dump(handle, raw, nodes)
    raise MegaPasswordRequired("This folder is password-protected.")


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
    (Chunk MACs are not verified — fine for this use case.)
    v8.4: no permanent FAILED cache anymore — one error no longer blocks
    the whole folder, and failures are logged."""
    url = None
    total = 0
    last_error = "MEGA gave no download URL"
    for body, use_url in _g_attempts(entry, folder_handle):
        try:
            raw = await _api(body, folder_handle=folder_handle if use_url else None)
        except MegaError as exc:
            last_error = str(exc)
            continue
        if raw.get("g"):
            url = raw["g"]
            total = int(raw.get("s") or entry.get("size") or 0)
            _G_CACHE[folder_handle] = ("OK", body, use_url)
            log.info("g-request OK for folder %s body=%s url_n=%s",
                     folder_handle, body, use_url)
            break
        last_error = "MEGA gave no download URL for " + entry.get("name", "file")
    if not url:
        log.info("no download URL for %r (folder %s): %s",
                 entry.get("name"), folder_handle, last_error)
        raise MegaError(last_error)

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
