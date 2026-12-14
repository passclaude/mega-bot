"""
bot.py — MEGA Telegram bot (v8.6) — use together with mega_folder.py

Changes in v8.6 (fixes):
* Port fixed: uses the PORT value from the host, default 10000 (Render default).
* Download folder is created at start (it did not exist -> download failed).
* TMP_DIR and TEMP_DIR are both accepted (your Dockerfile used TEMP_DIR).
* A failed Telegram send is now reported, not silently dropped.
"""

import logging
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

from dotenv import load_dotenv
from telegram import Update
from telegram.constants import ChatAction
from telegram.error import TelegramError
from telegram.ext import (Application, CommandHandler, MessageHandler,
                          filters)

import mega_folder
from mega_folder import MegaError, MegaPasswordRequired, MegaWrongPassword

load_dotenv()

BOT_TOKEN = os.environ.get("BOT_TOKEN", "")
PORT = int(os.environ.get("PORT", "10000"))         # Render sets PORT (default 10000)
MAX_SEND = 49 * 1024 * 1024          # Telegram bots can upload max 50 MB
TMP_DIR = os.environ.get("TMP_DIR") or os.environ.get("TEMP_DIR") or "/tmp/downloads"
EDIT_EVERY = 4.0                     # seconds between progress-message edits

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s | %(message)s",
)
log = logging.getLogger("bot")
logging.getLogger("httpx").setLevel(logging.WARNING)

pending_password = {}   # chat_id -> {"link": ..., "tries": n}
active_jobs = set()     # chat_ids with a running download
cancel_flags = set()    # chat_ids that requested cancel


class _Health(BaseHTTPRequestHandler):
    def _reply(self, with_body=True):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        if with_body:
            self.wfile.write(b"MEGA bot is running")

    def do_GET(self):
        self._reply()

    def do_HEAD(self):
        self._reply(with_body=False)

    def do_POST(self):
        self._reply(with_body=False)

    def log_message(self, *args):
        pass


def _start_health_server():
    def run():
        try:
            HTTPServer(("0.0.0.0", PORT), _Health).serve_forever()
        except Exception as exc:
            log.error("health server stopped: %s", exc)
    threading.Thread(target=run, daemon=True).start()


HELP_TEXT = (
    "I download MEGA folders for you.\n\n"
    "• Send a folder link (https://mega.nz/folder/xxxx#yyyy)\n"
    "  → I open it instantly and send you every file inside it,\n"
    "    including files in sub-folders.\n"
    "• If (and only if) the folder is really password-protected,\n"
    "  I ask for the password.\n"
    "• Files over 50 MB are sent as a mega.nz link instead\n"
    "  (that is Telegram's limit for bots).\n"
    "• /debug <link> — show the raw MEGA response (for diagnosis).\n\n"
    "Commands:\n/start — this help\n/cancel — stop the current job"
)


async def cmd_start(update: Update, context):
    await update.message.reply_text(HELP_TEXT)


async def cmd_cancel(update: Update, context):
    chat_id = update.effective_chat.id
    pending_password.pop(chat_id, None)
    if chat_id in active_jobs:
        cancel_flags.add(chat_id)
        await update.message.reply_text("Stopping the current download…")
    else:
        await update.message.reply_text("Nothing to cancel.")


async def cmd_debug(update: Update, context):
    """Dumps the raw MEGA response for a folder link into the chat."""
    parts = (update.message.text or "").split(maxsplit=1)
    if len(parts) < 2:
        await update.message.reply_text("Usage: /debug <mega folder link>")
        return
    try:
        report = await mega_folder.debug_link(parts[1].strip())
    except MegaError as exc:
        await update.message.reply_text("❌ %s" % exc)
        return
    except Exception as exc:
        log.exception("debug failed")
        await update.message.reply_text("❌ debug failed: %s" % exc)
        return
    for i in range(0, len(report), 3800):
        await update.message.reply_text(report[i:i + 3800])


async def handle_message(update: Update, context):
    chat_id = update.effective_chat.id
    text = (update.message.text or "").strip()
    if not text:
        return
    looks_like_link = "mega.nz" in text.lower() or "mega.io" in text.lower()

    # a new link always replaces a pending password request
    if chat_id in pending_password and looks_like_link:
        pending_password.pop(chat_id, None)

    if chat_id in pending_password and not text.startswith("/"):
        await _handle_password(update, context, text)
        return

    if not looks_like_link:
        await update.message.reply_text(
            "Send me a MEGA link (https://mega.nz/folder/xxxx#yyyy)."
        )
        return

    if chat_id in active_jobs:
        await update.message.reply_text("I'm still busy with the previous link — /cancel it first.")
        return

    status = await update.message.reply_text("🔎 Opening the MEGA link…")
    try:
        info = await mega_folder.open_link(text)
    except MegaPasswordRequired:
        pending_password[chat_id] = {"link": text, "tries": 0}
        await status.edit_text(
            "🔒 This MEGA folder is password-protected.\n"
            "Send me the password (or /cancel)."
        )
        return
    except MegaError as exc:
        await status.edit_text("❌ %s" % exc)
        return
    except Exception as exc:
        log.exception("unexpected error while opening link")
        await status.edit_text("❌ Could not open the link: %s" % exc)
        return

    await _download_and_send(update, context, status, info)


async def _handle_password(update: Update, context, password):
    chat_id = update.effective_chat.id
    state = pending_password[chat_id]
    status = await update.message.reply_text("🔓 Unlocking the folder…")
    try:
        info = await mega_folder.open_link(state["link"], password=password)
    except MegaWrongPassword:
        state["tries"] += 1
        if state["tries"] >= 3:
            pending_password.pop(chat_id, None)
            await status.edit_text(
                "❌ Wrong password 3 times — giving up.\n"
                "Send the folder link again to start over."
            )
        else:
            await status.edit_text(
                "❌ Wrong password (try %d/3).\nSend it again, or /cancel." % state["tries"]
            )
        return
    except MegaError as exc:
        pending_password.pop(chat_id, None)
        await status.edit_text("❌ %s" % exc)
        return
    pending_password.pop(chat_id, None)
    await _download_and_send(update, context, status, info)


async def _download_and_send(update: Update, context, status, info):
    chat_id = update.effective_chat.id
    files = info.get("files") or []
    if not files:
        await status.edit_text("📂 Nothing to download — the folder is empty.")
        return

    active_jobs.add(chat_id)
    folder_handle = info.get("folder_handle")
    total_mb = sum(f.get("size") or 0 for f in files) / 1048576.0
    sent = sent_link = failed = 0
    problems = []          # collected and sent as ONE message at the end
    last_edit = 0.0
    try:
        try:
            os.makedirs(TMP_DIR, exist_ok=True)
        except OSError as exc:
            log.error("cannot create %s: %s", TMP_DIR, exc)

        try:
            await status.edit_text(
                "📂 %s\n🗂 %d file(s), %.1f MB total. Starting…" %
                (info.get("name") or "MEGA folder", len(files), total_mb)
            )
        except TelegramError:
            pass

        for i, f in enumerate(files, 1):
            if chat_id in cancel_flags:
                await update.message.reply_text(
                    "⏹ Stopped by /cancel — %d/%d done." % (i - 1, len(files)))
                return

            label = f.get("path") or f.get("name") or "file"
            tmp_path = os.path.join(TMP_DIR, "mega_%s_%d" % (chat_id, i))
            try:
                await mega_folder.download_file(f, folder_handle, tmp_path)
                size = os.path.getsize(tmp_path)
                if size <= MAX_SEND:
                    await context.bot.send_chat_action(
                        chat_id=chat_id, action=ChatAction.UPLOAD_DOCUMENT)
                    with open(tmp_path, "rb") as fh:
                        await update.message.reply_document(
                            document=fh,
                            filename=f.get("name") or os.path.basename(label) or "file")
                    sent += 1
                else:
                    sent_link += 1
                    problems.append(
                        "📦 %s is %.0f MB — too big for Telegram bots (50 MB limit).\n"
                        "Direct MEGA link: %s" %
                        (f.get("name"), size / 1048576.0,
                         mega_folder.public_file_link(f))
                    )
            except MegaError as exc:
                failed += 1
                problems.append("⚠️ %s: %s" % (label, exc))
            except TelegramError as exc:
                failed += 1
                log.exception("telegram send failed for %s", label)
                problems.append("⚠️ %s: Telegram refused the file (%s)" % (label, exc))
            except Exception:
                log.exception("download/send failed for %s", label)
                failed += 1
                problems.append("⚠️ %s: download failed" % label)
            finally:
                try:
                    if os.path.exists(tmp_path):
                        os.remove(tmp_path)
                except OSError:
                    pass

            # throttle the progress edits (Telegram flood-limits edits too)
            now = time.monotonic()
            if i < len(files) and now - last_edit >= EDIT_EVERY:
                last_edit = now
                try:
                    await status.edit_text(
                        "⬇️ (%d/%d) %s — %.1f MB" %
                        (i, len(files), label, (f.get("size") or 0) / 1048576.0)
                    )
                except TelegramError:
                    pass

        if problems:
            chunks = []
            current = ""
            for p in problems:
                if len(current) + len(p) > 3500:
                    chunks.append(current)
                    current = ""
                current += p + "\n"
            if current:
                chunks.append(current)
            for chunk in chunks:
                try:
                    await update.message.reply_text(chunk)
                except TelegramError:
                    pass

        log.info("job chat=%s folder=%r sent=%d link=%d failed=%d",
                 chat_id, info.get("name"), sent, sent_link, failed)
        await update.message.reply_text(
            "✅ Finished %s — sent: %d, sent as link: %d, failed: %d" %
            (info.get("name") or "folder", sent, sent_link, failed)
        )
    finally:
        active_jobs.discard(chat_id)
        cancel_flags.discard(chat_id)


async def on_error(update, context):
    # keeps Telegram hiccups (flood control, bad gateway, conflicts) as log
    # lines instead of looking like crashes
    log.error("Telegram error: %s", context.error)


def main():
    # start the web server FIRST, so the host can see an open port
    # even when the settings below are wrong
    _start_health_server()
    log.info("process started | PORT=%d | TMP_DIR=%s | token=%s",
             PORT, TMP_DIR, "set" if BOT_TOKEN else "MISSING")
    if not BOT_TOKEN:
        log.error("BOT_TOKEN is not set — add it in Render → Environment, then redeploy.")
        raise SystemExit(1)
    app = Application.builder().token(BOT_TOKEN).build()
    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("help", cmd_start))
    app.add_handler(CommandHandler("cancel", cmd_cancel))
    app.add_handler(CommandHandler("debug", cmd_debug))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_message))
    app.add_error_handler(on_error)
    log.info("Bot starting (long polling). Health server on port %d.", PORT)
    app.run_polling(allowed_updates=Update.ALL_TYPES, drop_pending_updates=True)


if __name__ == "__main__":
    main()
