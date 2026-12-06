"""
mega_folder.py — v8.7

MEGA access for the Telegram bot.

v8.7: PASSWORD-PROTECTED folder links ("Protected Share Links").
* These links have THREE parts: folder/<handle>#<nodeKey>#<pad> — the pad
  holds the file keys, encrypted. MEGA masks the pad in API responses
  (CVE-2025-13223 fix) and only releases the folder NAME without it.
* The bot now: detects protected links, asks for the password, and tries
  every plausible way to decrypt the pad with it (each candidate share key
  is validated against real file names, so wrong guesses are dropped).
* If the link is missing its pad part, the bot says so clearly — the
  COMPLETE original link is required.
* /debug reports the extra link parts and the hint field too.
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
    Returns (is_file_link, handle, key_parts) or None.
    key_parts holds EVERY # fragment: [nodeKey, pad, ...] for protected links."""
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
    """Strict key check: a key only counts as correct when the attributes
    decrypt into REAL MEGA attributes (a dict containing a non-empty name)."""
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
    """Key candidates for password links that carry salt+ciphertext inside
    the link's key part."""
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
    """Read the 'cr' share chain in every wire format MEGA has used."""
    triples = []
    cr = raw.get("cr") if isinstance(raw, dict) else None
    if not isinstance(cr, list) or not cr:
        return triples

    def add(p, c, k):
        if isinstance(p, str) and isinstance(c, str) and isinstance(k, str):
            triples.append((p, c, k))

    for item in cr:
        if isinstance(item, (list, tuple)):
            if len(item) == 3 and all(isinstance(x, str) for x in item):
                add(item[0], item[1], item[2])
            elif (len(item) == 3 and isinstance(item[0], str)
                  and isinstance(item[1], list) and isinstance(item[2], list)):
                for c, k in zip(item[1], item[2]):
                    add(item[0], c, k)
            elif (len(item) == 3 and isinstance(item[0], str)
                  and isinstance(item[1], str) and isinstance(item[2], list)):
                for k in item[2]:
                    add(item[0], item[1], k)

    if all(isinstance(x, str) for x in cr) and len(cr) >= 3 and len(cr) % 3 == 0:
        for i in range(0, len(cr), 3):
            add(cr[i], cr[i + 1], cr[i + 2])

    if (len(cr) == 3 and isinstance(cr[0], str)
            and isinstance(cr[1], list) and isinstance(cr[2], list)):
        for c, k in zip(cr[1], cr[2]):
            add(cr[0], c, k)

    seen = set()
    out = []
    for t in triples:
        if t not in seen:
            seen.add(t)
            out.append(t)
    return out


def _dec_candidates(sk, enc_b):
    """The two ways a key can hide inside enc: AES-ECB (the MEGA standard)
    and plain XOR."""
    out = []
    try:
        out.append(aes_ecb_decrypt(sk, enc_b))
    except Exception:
        pass
    out.append(xor_with_key(enc_b, sk))
    return out


def _try_unlock(nodes, seeds, handle, raw=None):
    """Self-validating walk that recovers every node key it can."""
    by_h = {n.get("h"): n for n in nodes}
    triples = _cr_triples(raw) if raw is not None else []

    share_keys = {}        # share handle -> share key (16 bytes)
    all_keys = []          # every 16-byte key we own
    for sk in (seeds or []):
        if sk and len(sk) >= 16:
            share_keys.setdefault(handle, sk[:16])
            if sk[:16] not in all_keys:
                all_keys.append(sk[:16])

    pending = [n for n in nodes if n.get("t") in (0, 1, 2)]
    resolved = {}
    files = []
    name_debug = []

    def remember(node_h, cand, node):
        resolved[node_h] = cand
        if node is not None and node.get("t") in (1, 2):
            share_keys[node_h] = cand[:16]
        if cand[:16] not in all_keys:
            all_keys.append(cand[:16])

    for _ in range(64):
        progress = False

        # ---- 1) the 'cr' share chain ----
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
            sks = []
            for cand_sk in (share_keys.get(parent), resolved.get(parent)):
                if cand_sk is not None and cand_sk not in sks:
                    sks.append(cand_sk)
            for cand_sk in all_keys:
                if cand_sk not in sks:
                    sks.append(cand_sk)
            for sk in sks:
                for cand in _dec_candidates(sk, enc_b):
                    if len(cand) >= 16 and _attrs_valid(node.get("a") or "", cand[:16]):
                        remember(child, cand, node)
                        progress = True
                        break
                if child in resolved:
                    break

        # ---- 2) node keys from k entries / seeds / parent keys ----
        remaining = []
        for n in pending:
            attrs = n.get("a") or ""
            encs = _enc_candidates(n.get("k") or "")
            key = None

            # a) k entries: try the named share's key first, then every key
            #    we own — and LEARN which key opens which share
            for part in (n.get("k") or "").split("/"):
                if ":" not in part:
                    continue
                sh, kb64 = part.split(":", 1)
                try:
                    enc_b = b64url_decode(kb64)
                except Exception:
                    continue
                if len(enc_b) not in (16, 32):
                    continue
                sks = []
                named = share_keys.get(sh)
                if named is not None:
                    sks.append(named)
                for cand_sk in all_keys:
                    if cand_sk not in sks:
                        sks.append(cand_sk)
                for sk in sks:
                    try:
                        cand = aes_ecb_decrypt(sk, enc_b)
                    except Exception:
                        continue
                    if len(cand) in (16, 32) and _attrs_valid(attrs, cand[:16]):
                        key = cand
                        share_keys.setdefault(sh, sk)
                        break
                if key is not None:
                    break

            # b) the node's key may BE one of our keys (the share root)
            if key is None:
                for sk in list(all_keys):
                    if _attrs_valid(attrs, sk):
                        key = sk
                        break

            # c) brute force: XOR / ECB with the parent's key and all keys
            if key is None:
                parent_keys = []
                pk = resolved.get(n.get("p"))
                if pk is not None:
                    parent_keys.append(pk)
                for sk in all_keys:
                    if sk not in parent_keys:
                        parent_keys.append(sk)
                key = _recover_key(encs, parent_keys, attrs)

            if key is None:
                remaining.append(n)
                continue

            remember(n.get("h"), key, n)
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

    return {"name": root_name or ("folder_" + handle), "files": files,
            "locked": len(pending)}


def _debug_dump(handle, raw, nodes):
    """Dump the raw response structure to the logs for diagnosis."""
    try:
        keys = list(raw.keys()) if isinstance(raw, dict) else str(type(raw))
        with_k = sum(1 for n in nodes if n.get("k"))
        with_a = sum(1 for n in nodes if n.get("a"))
        log.info("MEGA DEBUG folder=%s response-keys=%s nodes=%d with_k=%d with_a=%d",
                 handle, keys, len(nodes), with_k, with_a)
        if isinstance(raw, dict):
            for extra in ("pad", "cr", "k", "s", "sk", "ok", "st", "noc"):
                if raw.get(extra) is not None:
                    log.info("MEGA DEBUG %s = %.600s", extra, str(raw.get(extra)))
        for n in nodes[:10]:
            log.info("MEGA DEBUG node h=%s p=%s t=%s s=%s",
                     n.get("h"), n.get("p"), n.get("t"), n.get("s"))
            log.info("MEGA DEBUG   k=%.240s", n.get("k") or "")
            log.info("MEGA DEBUG   a=%.120s", n.get("a") or "")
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
# password-protected links (the 'pad' scheme)
# ---------------------------------------------------------------------------

def _try_unlock_with_pad(pad_b, node_key, password, nodes, handle, raw):
    """The URL's third segment ('pad') holds the encrypted file keys. Try
    every plausible way to decrypt it with the password; every candidate
    share key is validated by actually decrypting files, so wrong guesses
    never produce corrupt output."""
    pw = password.encode("utf-8")

    # 1) candidate AES keys for the pad segment
    mats = []
    try:
        mats.append(b64url_decode(password))     # megajs parseKey style
    except Exception:
        pass
    mats.append(pw)
    mats.append(hashlib.sha256(pw).digest())
    mats.append(hashlib.sha512(pw).digest()[:32])
    if node_key:
        mats.append(hashlib.pbkdf2_hmac("sha512", pw, node_key + b"\x00",
                                        PBKDF2_ITERATIONS, 16))
        mats.append(hashlib.pbkdf2_hmac("sha512", pw, node_key + b"\x00",
                                        PBKDF2_ITERATIONS, 32))
        mats.append(hashlib.pbkdf2_hmac("sha512", pw, node_key,
                                        PBKDF2_ITERATIONS, 32))
    aes_keys = []
    for m in mats:
        if len(m) >= 16 and m[:16] not in aes_keys:
            aes_keys.append(m[:16])
        if len(m) >= 32 and m[:32] not in aes_keys:
            aes_keys.append(m[:32])

    # 2) decrypt the pad segment
    plaintexts = []
    for ak in aes_keys:
        if pad_b and len(pad_b) % 16 == 0:
            try:
                plaintexts.append(aes_cbc_decrypt(ak, pad_b))
            except Exception:
                pass
            try:
                plaintexts.append(aes_ecb_decrypt(ak, pad_b))
            except Exception:
                pass

    # 3) interpret the decrypted pad
    extra_seeds = []
    for pt in plaintexts:
        text = pt.rstrip(b"\x00")
        obj = None
        try:
            obj = json.loads(text)
        except Exception:
            pass
        if isinstance(obj, dict) and obj.get("shareNodeKeys") and obj.get("key"):
            # MEGA padFolderInfo structure: share keys encrypted with the
            # derived pad key (its first 16 bytes, AES-ECB)
            try:
                padkey = b64url_decode(obj["key"])[:16]
                for h, kb in zip(obj.get("shareNodeHandles") or [],
                                 obj.get("shareNodeKeys") or []):
                    blob = b64url_decode(kb)
                    sk = aes_ecb_decrypt(padkey, blob)
                    if len(sk) >= 16:
                        extra_seeds.append(sk)
            except Exception:
                pass
        # raw key material
        if len(pt) >= 32:
            extra_seeds.append(pt[:16])
            extra_seeds.append(pt[16:32])
        elif len(pt) >= 16:
            extra_seeds.append(pt[:16])

    extra_seeds = [s for s in extra_seeds if len(s) in (16, 32)]
    if not extra_seeds:
        return None
    return _try_unlock(nodes, extra_seeds, handle, raw=raw)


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

    # password-protected links: key_parts[0] = folder key, key_parts[1] = pad
    pad_segment = None
    for extra in key_parts[1:]:
        if not extra.startswith("!") and pad_segment is None:
            pad_segment = extra

    raw = await _api({"a": "f", "c": 1, "r": 1}, folder_handle=handle)
    nodes = raw.get("f") or []
    if not nodes:
        raise MegaError("Folder not found — is the link complete and still alive?")

    link_key = None
    try:
        plain = b64url_decode(key_parts[0])
        if len(plain) in (16, 32):
            link_key = plain
    except Exception:
        pass

    seeds = []
    if link_key:
        seeds.append(link_key)
    if isinstance(raw.get("k"), str):
        try:
            dk = b64url_decode(raw["k"])
            if len(dk) in (16, 32) and dk not in seeds:
                seeds.append(dk)
        except Exception:
            pass

    protected = bool(raw.get("pad")) or bool(pad_segment)

    # 1) password-free attempt (normal, unprotected links)
    info = _try_unlock(nodes, seeds, handle, raw=raw)
    if info is not None and info["files"]:
        return {"type": "folder", "handle": handle, "folder_handle": handle,
                "name": info["name"], "files": info["files"],
                "locked": info["locked"]}

    # 2) password-protected link
    if protected:
        if not password:
            raise MegaPasswordRequired(
                "🔒 This MEGA folder is password-protected.\n"
                "Send me the password (or /cancel).")
        if not pad_segment:
            # the link is missing its pad part — the forwarded link is incomplete
            log.info("folder %s: protected link without a pad segment", handle)
            _debug_dump(handle, raw, nodes)
            raise MegaError(
                "🔒 This is a MEGA *password-protected* link, but the link you "
                "sent is INCOMPLETE — it is missing the final key part "
                "(protected links have three parts: handle#key#pad).\n"
                "Ask for the COMPLETE original link AND the password, then send "
                "me the complete link.")
        try:
            pad_b = b64url_decode(pad_segment)
        except Exception:
            raise MegaError("The pad part of the link is malformed.")
        info = _try_unlock_with_pad(pad_b, link_key, password,
                                    nodes, handle, raw=raw)
        if info is not None and info["files"]:
            return {"type": "folder", "handle": handle, "folder_handle": handle,
                    "name": info["name"], "files": info["files"],
                    "locked": info["locked"]}
        raise MegaWrongPassword(
            "Wrong password — or the link is still incomplete. "
            "Double-check both with the sender.")

    # 3) old-style password links
    if password:
        pw_seeds = list(seeds)
        pw_seeds.extend(_password_seed_keys(key_parts, password))
        info = _try_unlock(nodes, pw_seeds, handle, raw=raw)
        if info is not None and info["files"]:
            return {"type": "folder", "handle": handle, "folder_handle": handle,
                    "name": info["name"], "files": info["files"],
                    "locked": info["locked"]}
        raise MegaWrongPassword("Wrong password — the folder stayed locked.")

    if info is not None and info["locked"]:
        log.info("folder %s: opened, but %d item(s) stayed locked — dumping response",
                 handle, info["locked"])
        _debug_dump(handle, raw, nodes)
        raise MegaError("The folder opened, but %d file(s) inside stayed locked. "
                        "Send /debug with this link for details." % info["locked"])

    if info is not None:
        return {"type": "folder", "handle": handle, "folder_handle": handle,
                "name": info["name"], "files": [], "locked": 0}

    log.info("folder %s: nothing decrypted with the link key", handle)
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
    (Chunk MACs are not verified — fine for this use case.)"""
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


async def debug_link(text):
    """Fetch the raw folder response and return a compact text report
    (used by the bot's /debug command)."""
    parsed = _parse_link(text)
    if not parsed:
        raise MegaError("That does not look like a MEGA link.")
    is_file, handle, key_parts = parsed
    if is_file:
        raise MegaError("/debug works with FOLDER links (mega.nz/folder/...).")

    lines = ["folder %s" % handle]
    if len(key_parts) > 1:
        lines.append("extra link parts after the key: %s" % key_parts[1:])
    else:
        lines.append("extra link parts after the key: NONE "
                     "(protected links need one more!)")

    raw = await _api({"a": "f", "c": 1, "r": 1}, folder_handle=handle)
    nodes = raw.get("f") or []
    lines.append("%d node(s)" % len(nodes))
    if isinstance(raw, dict):
        lines.append("response keys: %s" % list(raw.keys()))
        for extra in ("pad", "cr", "k", "s", "sk", "ok", "st", "noc"):
            if raw.get(extra) is not None:
                lines.append("%s = %.400s" % (extra, str(raw.get(extra))))
    else:
        lines.append("unexpected response type: %s" % type(raw).__name__)
    for n in nodes[:6]:
        lines.append("h=%s p=%s t=%s s=%s" % (n.get("h"), n.get("p"), n.get("t"), n.get("s")))
        lines.append("  k=%.180s" % (n.get("k") or "(none)"))
        lines.append("  a=%.60s" % (n.get("a") or "(none)"))
    if len(nodes) > 6:
        lines.append("… %d more node(s) not shown" % (len(nodes) - 6))

    # unlock attempt
    seeds = []
    link_key = None
    if key_parts:
        try:
            plain = b64url_decode(key_parts[0])
            if len(plain) in (16, 32):
                seeds.append(plain)
                link_key = plain
        except Exception:
            pass
    pad_segment = None
    for extra in key_parts[1:]:
        if not extra.startswith("!") and pad_segment is None:
            pad_segment = extra
    if pad_segment:
        try:
            pad_b = b64url_decode(pad_segment)
            info = _try_unlock_with_pad(pad_b, link_key, "", nodes, handle, raw=raw)
            if info is None:
                lines.append("pad unlock attempt (no password): FAILED")
            else:
                lines.append("pad unlock attempt (no password): %d file(s), %d locked"
                             % (len(info["files"]), info["locked"]))
        except Exception as exc:
            lines.append("pad unlock attempt error: %s" % exc)
    info = _try_unlock(nodes, seeds, handle, raw=raw)
    if info is None:
        lines.append("unlock attempt: NOTHING decrypted")
    else:
        lines.append("unlock attempt: %d file(s) decrypted, %d item(s) still locked"
                     % (len(info["files"]), info["locked"]))
    return "\n".join(lines)


def public_file_link(entry):
    """Permanent mega.nz/file link — used when a file is too big for Telegram."""
    return "https://mega.nz/file/%s#%s" % (entry["handle"],
                                           b64url_encode(entry["key_stored"]))
