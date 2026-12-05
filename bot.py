"""bot.py — MEGA Telegram bot (v7.1). Use together with mega_folder.py v7.1 (httpx version)."""

import asyncio, logging, os, shutil, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer

from dotenv import load_dotenv
from telegram.error import TelegramError
from telegram.ext import Application, CommandHandler, MessageHandler, filters

import mega_folder

try:
    import pyzipper
except ImportError:
    pyzipper = None

load_dotenv()

BOT_TOKEN = (os.environ.get("BOT_TOKEN") or os.environ.get("TELEGRAM_BOT_TOKEN")
             or os.environ.get("TOKEN"))
if not BOT_TOKEN:
    raise SystemExit("No bot token! Add BOT_TOKEN in Render -> Environment.")

MAX_SEND_BYTES = 49 * 1024 * 1024      # Telegram bots can send max 50 MB per file
DOWNLOAD_ROOT = os.path.join(tempfile.gettempdir(), "mega_tg_bot")
VIDEO_EXT = (".mp4", ".mkv", ".avi", ".mov", ".webm", ".m4v", ".3gp")
os.makedirs(DOWNLOAD_ROOT, exist_ok=True)

logging.basicConfig(format="%(asctime)s %(levelname)s %(name)s %(message)s", level=logging.INFO)
logging.getLogger("httpx").setLevel(logging.WARNING)
log = logging.getLogger("bot")

user_state = {}   # chat_id -> pending step (folder password / zip password)

class ZipPasswordNeeded(Exception):
    pass

# ---------- helpers ----------

def _fmt_size(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{int(n)} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024

def _safe_name(name):
    name = "".join(c for c in name if c not in '\\/:*?"<>|\r\n\t').strip()
    return name or "file"

async def _safe_edit(message, text):
    try:
        await message.edit_text(text)
    except TelegramError:
        pass

async def _send_one_file(context, chat_id, path, name):
    if not os.path.isfile(path) or os.path.getsize(path) == 0:
        return False
    size = os.path.getsize(path)
    if size > MAX_SEND_BYTES:
        await context.bot.send_message(
            chat_id, f"⚠️ “{name}” is {_fmt_size(size)} — bots can send max 50 MB per file, skipped it.")
        return False
    try:
        if name.lower().endswith(VIDEO_EXT):
            await context.bot.send_video(chat_id, video=path, caption=name, supports_streaming=True)
        else:
            await context.bot.send_document(chat_id, document=path, caption=name, filename=name)
        return True
    except TelegramError as e:
        await context.bot.send_message(chat_id, f"⚠️ Could not send “{name}”: {e}")
        return False

def _extract_zip(zip_path, out_dir, passwords):
    if pyzipper is None:
        raise RuntimeError("pyzipper is not installed")
    with pyzipper.AESZipFile(zip_path) as z:
        for pwd in passwords:
            try:
                z.extractall(out_dir, pwd=pwd)
                return [i for i in z.namelist() if not i.endswith("/")]
            except RuntimeError:
                continue
    raise ZipPasswordNeeded()

# ---------- flows ----------

async def _extract_and_send(context, chat_id, zip_path, out_dir, passwords):
    try:
        names = _extract_zip(zip_path, out_dir, passwords)
    except ZipPasswordNeeded:
        user_state[chat_id] = {"kind": "zip_password", "zip_path": zip_path, "out_dir": out_dir}
        await context.bot.send_message(chat_id, "🔐 Wrong ZIP password — send it again (or /cancel).")
        return
    count = 0
    for nm in names:
        if await _send_one_file(context, chat_id, os.path.join(out_dir, nm), os.path.basename(nm)):
            count += 1
    try:
        os.remove(zip_path)
    except OSError:
        pass
    await context.bot.send_message(chat_id, f"✅ ZIP extracted — {count} file(s) sent.")

async def _download_folder(context, chat_id, res, status):
    files = res.get("files", [])
    if not files:
        await _safe_edit(status, "📂 That link has no downloadable files.")
        return
    await _safe_edit(status, f"📂 Found {len(files)} file(s). Downloading…")
    workdir = tempfile.mkdtemp(prefix="job_", dir=DOWNLOAD_ROOT)
    sent, seen = 0, {}

    for i, f in enumerate(files, 1):
        safe = _safe_name(f["name"])
        base, ext = os.path.splitext(safe)
        n = seen.get(safe, 0); seen[safe] = n + 1
        if n:
            safe = f"{base}_{n}{ext}"
        path = os.path.join(workdir, safe)
        prog = {"t": 0.0}

        def on_prog(done, total, i=i, f=f):
            if total and time.time() - prog["t"] > 5:
                prog["t"] = time.time()
                asyncio.ensure_future(_safe_edit(
                    status, f"⬇️ {i}/{len(files)} {f['name']} — {int(done * 100 / total)}%"))

        try:
            await mega_folder.download_file(
                f, dest_path=path,
                folder_handle=res["handle"] if res["kind"] == "folder" else None,
                p_param=res.get("share_key") if res.get("used_password") else None,
                progress_cb=on_prog)
        except Exception as e:
            await context.bot.send_message(chat_id, f"⚠️ Could not download “{f['name']}”: {e}")
            continue

        if f["name"].lower().endswith(".zip") and pyzipper:
            try:
                pws = [None] + ([res["folder_password"]] if res.get("folder_password") else [])
                names = _extract_zip(path, workdir, pws)
                for nm in names:
                    if await _send_one_file(context, chat_id, os.path.join(workdir, nm), os.path.basename(nm)):
                        sent += 1
                try:
                    os.remove(path)
                except OSError:
                    pass
                continue
            except ZipPasswordNeeded:
                user_state[chat_id] = {"kind": "zip_password", "zip_path": path, "out_dir": workdir}
                await context.bot.send_message(
                    chat_id, "🔐 That ZIP is password-protected.\nSend me the ZIP password (or /cancel).")
                continue
            except Exception as e:
                await context.bot.send_message(
                    chat_id, f"⚠️ Could not extract “{f['name']}”: {e} — sending the zip itself.")

        if await _send_one_file(context, chat_id, path, f["name"]):
            sent += 1
        try:
            os.remove(path)
        except OSError:
            pass

    await _safe_edit(status, f"✅ Finished — {sent} file(s) sent.")

# ---------- handlers ----------

async def start(update, context):
    msg = update.effective_message
    if msg:
        await msg.reply_text(
            "👋 Send me a MEGA link.\n\n"
            "• Normal folders: I download the files right away — no password asked.\n"
            "• Password-protected folders: I ask for the folder password only then.\n"
            "• ZIP files: extracted automatically (ZIP password only if needed).\n\n"
            "/cancel to stop the current step.")

async def cancel(update, context):
    user_state.pop(update.effective_chat.id, None)
    msg = update.effective_message
    if msg:
        await msg.reply_text("Cancelled.")

async def on_text(update, context):
    msg = update.effective_message      # <<< fixes the 'NoneType' crash
    if msg is None:
        return
    text = (msg.text or msg.caption or "").strip()
    if not text:
        return
    chat_id = msg.chat_id
    st = user_state.get(chat_id)

    if st and st.get("kind") == "folder_password":
        user_state.pop(chat_id, None)
        status = await msg.reply_text("🔓 Unlocking folder…")
        try:
            res = await mega_folder.open_mega_with_password(st["url"], text)
        except Exception as e:
            user_state[chat_id] = st
            await _safe_edit(status, f"❌ {e}\n\nSend the password again, or /cancel.")
            return
        if res["status"] == "error":
            user_state[chat_id] = st
            await _safe_edit(status, f"❌ {res['message']}\n\nSend the password again, or /cancel.")
            return
        await _download_folder(context, chat_id, res, status)
        return

    if st and st.get("kind") == "zip_password":
        user_state.pop(chat_id, None)
        await _extract_and_send(context, chat_id, st["zip_path"], st["out_dir"], [text])
        return

    if "mega.nz" in text.lower() or "mega.io" in text.lower():
        status = await msg.reply_text("📂 Opening the MEGA link…")
        try:
            res = await mega_folder.open_mega(text)
        except Exception as e:
            await _safe_edit(status, f"❌ {e}")
            return
        if res["status"] == "need_password":
            user_state[chat_id] = {"kind": "folder_password", "url": text}
            await _safe_edit(status, "🔒 This MEGA folder is password-protected.\n"
                                     "Send me the folder password (or /cancel).")
            return
        if res["status"] == "error":
            await _safe_edit(status, f"❌ {res['message']}")
            return
        await _download_folder(context, chat_id, res, status)
        return

    await msg.reply_text("Send me a MEGA link 😊 (https://mega.nz/…)")

# ---------- cleanup job (same as your old sweep_old_dirs) ----------

async def sweep_old_dirs(context):
    cutoff = time.time() - 6 * 3600     # delete leftovers older than 6 hours
    try:
        for name in os.listdir(DOWNLOAD_ROOT):
            p = os.path.join(DOWNLOAD_ROOT, name)
            try:
                if os.path.getmtime(p) < cutoff:
                    shutil.rmtree(p, ignore_errors=True) if os.path.isdir(p) else os.remove(p)
            except OSError:
                pass
    except OSError:
        pass

# ---------- keep-alive server (for UptimeRobot / Render) ----------

class _KeepAliveHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"mega bot is running")

    def log_message(self, *args):
        pass

def _start_keepalive():
    port = int(os.environ.get("PORT", "10000"))
    try:
        server = HTTPServer(("0.0.0.0", port), _KeepAliveHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        log.info("Keep-alive server listening on port %s", port)
    except OSError as e:
        log.warning("Keep-alive server not started: %s", e)

# ---------- main (this is where add_handler lives now) ----------

def main():
    _start_keepalive()
    application = Application.builder().token(BOT_TOKEN).build()

    application.add_handler(CommandHandler("start", start))
    application.add_handler(CommandHandler("cancel", cancel))
    application.add_handler(MessageHandler((filters.TEXT | filters.CAPTION) & ~filters.COMMAND, on_text))
    application.job_queue.run_repeating(sweep_old_dirs, interval=1800, first=120)

    log.info("Bot starting…")
    application.run_polling(drop_pending_updates=True)

if __name__ == "__main__":
    main()
