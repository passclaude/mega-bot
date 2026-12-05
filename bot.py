# ===================== MEGA SECTION (v7) =====================
import asyncio, os, tempfile, time
import mega_folder
try:
    import pyzipper
except ImportError:
    pyzipper = None

user_state = {}

class ZipPasswordNeeded(Exception):
    pass

def _fmt(n):
    n = float(n)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or u == "TB":
            return f"{int(n)} B" if u == "B" else f"{n:.1f} {u}"
        n /= 1024

@app.on_message(filters.private)          # <- same name as your Client variable
async def on_text(client, msg):
    if msg is None:                        # <- fixes the NoneType crash
        return
    text = (getattr(msg, "text", None) or getattr(msg, "caption", None) or "").strip()
    if not text:
        return
    chat_id = msg.chat.id

    if text.startswith("/start"):
        await msg.reply_text("👋 Send me a MEGA link.\n• Normal folders: files download instantly.\n"
                             "• Protected folders: I ask for the password only then. /cancel to stop.")
        return
    if text.startswith("/cancel"):
        user_state.pop(chat_id, None)
        await msg.reply_text("Cancelled.")
        return

    st = user_state.get(chat_id)

    if st and st.get("kind") == "folder_password":
        user_state.pop(chat_id, None)
        status = await msg.reply_text("🔓 Unlocking folder…")
        res = await mega_folder.open_mega_with_password(st["url"], text)
        if res["status"] == "error":
            user_state[chat_id] = st
            await status.edit(f"❌ {res['message']}\n\nSend the password again, or /cancel.")
            return
        await _download_folder(client, chat_id, res, status)
        return

    if st and st.get("kind") == "zip_password":
        user_state.pop(chat_id, None)
        await _extract_and_send(client, chat_id, st["zip_path"], st["out_dir"], [text])
        return

    if "mega.nz" in text or "mega.io" in text:
        status = await msg.reply_text("📂 Opening the MEGA link…")
        try:
            res = await mega_folder.open_mega(text)
        except Exception as e:
            await status.edit(f"❌ {e}")
            return
        if res["status"] == "need_password":
            user_state[chat_id] = {"kind": "folder_password", "url": text}
            await status.edit("🔒 This MEGA folder is password-protected.\n"
                              "Send me the folder password (or /cancel).")
            return
        if res["status"] == "error":
            await status.edit(f"❌ {res['message']}")
            return
        await _download_folder(client, chat_id, res, status)
        return

    await msg.reply_text("Send me a MEGA link 😊")

VIDEO_EXT = (".mp4", ".mkv", ".avi", ".mov", ".webm", ".m4v", ".3gp")

async def _send_file(client, chat_id, path, name):
    if not os.path.isfile(path) or os.path.getsize(path) == 0:
        return
    if name.lower().endswith(VIDEO_EXT):
        await client.send_video(chat_id, path, caption=name, supports_streaming=True)
    else:
        await client.send_document(chat_id, path, caption=name)

def _extract_zip(zip_path, out_dir, passwords):
    with pyzipper.AESZipFile(zip_path) as z:
        for pwd in passwords:
            try:
                z.extractall(out_dir, pwd=pwd)
                return [i for i in z.namelist() if not i.endswith("/")]
            except RuntimeError:
                continue
    raise ZipPasswordNeeded()

async def _extract_and_send(client, chat_id, zip_path, out_dir, passwords):
    try:
        names = _extract_zip(zip_path, out_dir, passwords)
    except ZipPasswordNeeded:
        user_state[chat_id] = {"kind": "zip_password", "zip_path": zip_path, "out_dir": out_dir}
        await client.send_message(chat_id, "🔐 Wrong ZIP password — send it again (or /cancel).")
        return
    for n in names:
        await _send_file(client, chat_id, os.path.join(out_dir, n), os.path.basename(n))
    try:
        os.remove(zip_path)
    except OSError:
        pass
    await client.send_message(chat_id, "✅ ZIP extracted and sent.")

async def _download_folder(client, chat_id, res, status):
    files = res["files"]
    if not files:
        await status.edit("📂 That link has no downloadable files.")
        return
    await status.edit(f"📂 Found {len(files)} file(s). Downloading…")
    workdir = tempfile.mkdtemp(prefix="mega_")
    sent, seen = 0, {}
    for i, f in enumerate(files, 1):
        safe = "".join(c for c in f["name"] if c not in '\\/:*?"<>|').strip() or f"file_{i}"
        base, ext = os.path.splitext(safe)
        n = seen.get(safe, 0); seen[safe] = n + 1
        if n:
            safe = f"{base}_{n}{ext}"
        path = os.path.join(workdir, safe)
        prog = {"t": 0.0}
        def on_prog(done, total, i=i, f=f):
            if time.time() - prog["t"] > 5 and total:
                prog["t"] = time.time()
                asyncio.ensure_future(status.edit(
                    f"⬇️ {i}/{len(files)} {f['name']} — {int(done * 100 / total)}%"))
        try:
            await mega_folder.download_file(
                f,
                folder_handle=res["handle"] if res["kind"] == "folder" else None,
                p_param=res.get("share_key") if res.get("used_password") else None,
                dest_path=path, progress_cb=on_prog)
        except Exception as e:
            await client.send_message(chat_id, f"⚠️ Could not download “{f['name']}”: {e}")
            continue
        if f["name"].lower().endswith(".zip") and pyzipper:
            try:
                pws = [None] + ([res["folder_password"]] if res.get("folder_password") else [])
                names = _extract_zip(path, workdir, pws)
                for nm in names:
                    await _send_file(client, chat_id, os.path.join(workdir, nm), os.path.basename(nm))
                    sent += 1
                os.remove(path)
                continue
            except ZipPasswordNeeded:
                user_state[chat_id] = {"kind": "zip_password", "zip_path": path, "out_dir": workdir}
                await client.send_message(chat_id, "🔐 That ZIP is password-protected. Send me the ZIP password (or /cancel).")
                continue
            except Exception as e:
                await client.send_message(chat_id, f"⚠️ ZIP “{f['name']}”: {e} — sending the zip itself.")
        await _send_file(client, chat_id, path, f["name"])
        try:
            os.remove(path)
        except OSError:
            pass
        sent += 1
    await status.edit(f"✅ Finished — {sent} file(s) sent.")
# ===================== END MEGA SECTION =====================
