"""mega_folder.py — v7.3
FIX: the key in a MEGA folder link IS the root folder's key. Use it directly
for the root node; child nodes' keys are encrypted with it and decode as a chain.
(The root node's own `k` attribute in the API response is the owner's stored
copy, sealed with the owner's account key — it must be ignored.)"""

import base64, hashlib, json, logging, re, time
import httpx

try:
    from Crypto.Cipher import AES            # pycryptodome
    from Crypto.Util import Counter
except ImportError:
    from Cryptodome.Cipher import AES        # pycryptodomex
    from Cryptodome.Util import Counter

API_URL = "https://g.api.mega.co.nz/cs"
log = logging.getLogger("mega_folder")

MEGA_ERRORS = {
    -1: "MEGA internal error", -2: "bad request", -3: "busy — try again",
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
            msg, self.code = str(code_or_msg), None
        super().__init__(msg)

def b64d(s):
    if isinstance(s, str):
        s = s.encode()
    s = s.replace(b"-", b"+").replace(b"_", b"/")
    return base64.b64decode(s + b"=" * (-len(s) % 4))

def b64e(b):
    return base64.b64encode(b).decode().replace("+", "-").replace("/", "_").rstrip("=")

def aes_ecb_decrypt(data, key):
    return AES.new(key, AES.MODE_ECB).decrypt(data)

def aes_cbc_decrypt(data, key, iv=b"\0" * 16):
    return AES.new(key, AES.MODE_CBC, iv).decrypt(data)

def unmerge_file_key(k):
    a, b = k[:16], k[16:32]
    return bytes(x ^ y for x, y in zip(a, b)) + b

def _name_from_json(obj):
    if isinstance(obj, list) and obj:
        first = obj[0]
        if isinstance(first, str) and first.strip():
            return first
        if isinstance(first, dict):
            n = first.get("n")
            if isinstance(n, str) and n:
                return n
    if isinstance(obj, dict):
        n = obj.get("n")
        if isinstance(n, str) and n:
            return n
    return None

def decrypt_attr(attr_b64, key16):
    """Decrypt a node's `a` attribute -> its name. MEGA wraps the JSON name
    with padding bytes, so we locate the JSON instead of parsing the whole blob."""
    if not attr_b64:
        return None
    try:
        text = aes_cbc_decrypt(b64d(attr_b64), key16).decode("utf-8", "ignore")
        i = text.find("[")
        while i >= 0:
            try:
                obj, _ = json.JSONDecoder().raw_decode(text[i:])
                name = _name_from_json(obj)
                if name:
                    return name
            except Exception:
                pass
            i = text.find("[", i + 1)
        obj, _ = json.JSONDecoder().raw_decode(text)
        return _name_from_json(obj)
    except Exception:
        return None

_LINK_RE = re.compile(
    r"mega\.(?:nz|io)/(?:(folder|file)/([A-Za-z0-9_-]+)#([A-Za-z0-9_-]+)"
    r"|#(F|)!([A-Za-z0-9_-]+)!([A-Za-z0-9_-]+))")

def parse_mega_link(url):
    url = (url or "").strip()
    m = _LINK_RE.search(url)
    if not m:
        raise MegaError("That doesn't look like a MEGA link — send the full link (it must contain #).")
    if m.group(1):
        return m.group(1), m.group(2), m.group(3)
    return ("folder" if m.group(4) == "F" else "file"), m.group(5), m.group(6)

_seq = [int(time.time() * 1000) % 1000000]

def _seq_next():
    _seq[0] += 1
    return _seq[0]

async def _api(client, body, extra_params=None):
    params = {"id": str(_seq_next())}
    if extra_params:
        params.update(extra_params)
    r = await client.post(API_URL, json=body, params=params)
    try:
        resp = r.json()
    except Exception:
        raise MegaError(f"MEGA returned bad data (HTTP {r.status_code})")
    if isinstance(resp, int):
        raise MegaError(resp)
    if not isinstance(resp, list) or not resp:
        raise MegaError("unexpected MEGA response")
    res = resp[0]
    if isinstance(res, int):
        raise MegaError(res)
    return res

def _try_tree(nodes, link_key):
    keys, result, remaining = {}, [], list(nodes)
    for _ in range(4):
        progressed, still = False, []
        for node in remaining:
            k = node.get("k")
            enc, prefix = None, None
            if isinstance(k, str) and ":" in k and node.get("h"):
                prefix, enc_b64 = k.split(":", 1)
                try:
                    enc = b64d(enc_b64)
                except Exception:
                    enc = None
            # candidate node keys:
            node_keys = []
            if enc is not None:
                for ck in ([keys[prefix]] if prefix in keys else []) + [link_key]:
                    try:
                        dec = aes_ecb_decrypt(enc, ck)
                    except Exception:
                        continue
                    if len(dec) == 32:
                        dec = unmerge_file_key(dec)
                    if dec not in node_keys:
                        node_keys.append(dec)
            # the link key itself IS the folder key (this is how the root works):
            if link_key not in node_keys:
                node_keys.append(link_key)
            decoded = None
            for nk in node_keys:
                name = decrypt_attr(node.get("a"), nk[:16])
                if name is not None:
                    decoded = (nk, name)
                    break
            if decoded is None:
                still.append(node)
                continue
            nk, name = decoded
            keys[node["h"]] = nk
            n = dict(node)
            n["_name"], n["_key"] = name, nk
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

async def open_mega(url):
    kind, handle, key_str = parse_mega_link(url)
    if kind == "file":
        return await _open_file_link(handle, key_str)
    key = b64d(key_str)
    async with httpx.AsyncClient(timeout=30) as client:
        data = await _api(client, [{"a": "f", "c": 1, "r": 1}], {"n": handle})
        nodes = data.get("f", [])
                log.warning("MEGA reply: fields=%s nodes=%d", list(data.keys()), len(nodes))
        for nd in nodes[:6]:
            log.warning("  node h=%s p=%s t=%s kprefix=%s alen=%d",
                        nd.get("h"), nd.get("p"), nd.get("t"),
                        str(nd.get("k") or "").split(":")[0],
                        len(nd.get("a") or ""))
        tree = _try_tree(nodes, key)
        if tree:
            log.info("Folder %s opened with the link key — %d file(s)",
                     handle, sum(1 for n in tree if n.get("t") == 0))
            return _folder_ok(handle, key_str, tree, False)
        log.warning("Link key did not decrypt folder %s — asking for password. First node: %s",
                    handle, json.dumps(nodes[0])[:400] if nodes else "none")
        return {"status": "need_password", "kind": "folder", "url": url, "handle": handle}

async def open_mega_with_password(url, password):
    kind, handle, key_str = parse_mega_link(url)
    pw = password.encode("utf-8")
    async with httpx.AsyncClient(timeout=30) as client:
        data = await _api(client, [{"a": "f", "c": 1, "r": 1, "p": key_str}], {"n": handle})
        tree = _try_tree(data.get("f", []), b64d(key_str))
        if tree:
            return _folder_ok(handle, key_str, tree, False)
        pad = data.get("pad")
        salts = []
        if pad:
            try:
                salts.append(b64d(pad))
            except Exception:
                pass
            salts.append(pad.encode("utf-8"))
        salts.append(key_str.encode("utf-8"))
        try:
            salts.append(b64d(key_str))
        except Exception:
            pass
        seen = set()
        for salt in salts:
            for dklen in (16, 32):
                pw_key = hashlib.pbkdf2_hmac("sha512", pw, salt, 100_000, dklen=dklen)
                if pw_key in seen:
                    continue
                seen.add(pw_key)
                p_b64 = b64e(pw_key)
                try:
                    data2 = await _api(client,
                                       [{"a": "f", "c": 1, "r": 1, "p": p_b64}],
                                       {"n": handle, "p": p_b64})
                except MegaError as e:
                    log.info("unlock attempt (dklen=%d) rejected: %s", dklen, e)
                    continue
                cands = [pw_key]
                for entry in (data2.get("ok") or []):
                    try:
                        cands.append(aes_ecb_decrypt(b64d(entry["k"]), pw_key))
                    except Exception:
                        pass
                for cand in cands:
                    tree = _try_tree(data2.get("f", []), cand)
                    if tree:
                        log.info("Folder %s unlocked with password", handle)
                        return _folder_ok(handle, p_b64, tree, True, password)
        log.warning("Password unlock failed for folder %s", handle)
        return {"status": "error", "message": "Wrong password for this folder — try again."}

async def _open_file_link(handle, key_str):
    key = unmerge_file_key(b64d(key_str))
    async with httpx.AsyncClient(timeout=30) as client:
        data = await _api(client, [{"a": "g", "p": handle}])
    if "g" not in data:
        raise MegaError("MEGA did not return a download URL")
    name = decrypt_attr(data.get("at"), key[:16]) or "mega_file"
    return {"status": "ok", "kind": "file", "handle": handle,
            "files": [{"h": handle, "name": name, "size": int(data.get("s", 0)),
                       "key": key, "url": data["g"]}]}

async def download_file(entry, dest_path, folder_handle=None, p_param=None, progress_cb=None):
    key = entry["key"]
    tmo = httpx.Timeout(None, connect=30.0, read=300.0, write=300.0, pool=30.0)
    async with httpx.AsyncClient(timeout=tmo) as client:
        if entry.get("url"):
            url, total = entry["url"], int(entry.get("size", 0))
        else:
            if folder_handle:
                q = {"n": folder_handle}
                if p_param:
                    q["p"] = p_param
                data = await _api(client, [{"a": "g", "n": entry["h"]}], q)
            else:
                data = await _api(client, [{"a": "g", "p": entry["h"]}])
            if "g" not in data:
                raise MegaError(data if isinstance(data, int) else "no download URL")
            url, total = data["g"], int(data.get("s", 0))
        ctr = Counter.new(128, initial_value=int.from_bytes(key[16:24], "big") << 64)
        cipher = AES.new(key[:16], AES.MODE_CTR, counter=ctr)
        done, last = 0, [0.0]
        async with client.stream("GET", url) as r:
            r.raise_for_status()
            with open(dest_path, "wb") as f:
                async for chunk in r.aiter_bytes(1024 * 1024):
                    f.write(cipher.decrypt(chunk))
                    done += len(chunk)
                    if progress_cb and time.time() - last[0] > 5:
                        last[0] = time.time()
                        progress_cb(done, total)
    return total
