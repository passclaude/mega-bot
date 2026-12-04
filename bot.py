#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
bot.py — Mega → Telegram file-transfer bot (v2 — now with FOLDER support!)

What it does:
  1. Accepts Mega.nz FILE links and FOLDER links (with or without the key).
  2. Downloads files. If a key is missing or wrong, it PAUSES, asks you, retries.
  3. Unzips .zip files (normal + AES-encrypted), asking for passwords when
     needed; handles nested zips and clearly reports them.
  4. Uploads results to a private Telegram channel (CHANNEL_ID from .env).
  5. Deletes all temporary files when a job ends (success, failure, /cancel).
  6. Plain-English error messages everywhere; /cancel resets everything.

Folder downloads live in mega_folder.py (kept separate so this file stays
readable); this file imports it like any other tool.
"""

# =============================================================================
# 1. IMPORTS
# =============================================================================
import asyncio          # runs slow blocking work in a worker thread
import logging          # print() but professional: timestamped logs
import os               # reads environment variables (the .env file)
import re               # regular expressions: finding Mega links in text
import shutil           # deletes whole folders safely
import threading        # runs the tiny health-check web server in background
import time             # timestamps (folder names, cleanup sweeper)
import zipfile          # zip error classes; real zipping work is pyzipper's
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from dotenv import load_dotenv    # loads the .env file into environment vars
from mega import Mega             # mega.nz single-file downloader (pip: mega.py)
import mega_folder                # NEW: our folder-download module (same folder)
import pyzipper                   # zipfile that also opens AES-encrypted zips

from telegram import Update, MessageOriginChannel
from telegram.constants import ChatAction
from telegram.error import TelegramError
from telegram.ext import (
    Application,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

try:
    from mega.errors import RequestError   # Mega server said "no" (has .code)
except ImportError:                        # fallback so import never crashes
    class RequestError(Exception):
        code = None


# =============================================================================
# 2. CONFIGURATION — read the .env file once, at startup
# =============================================================================
load_dotenv()

BOT_TOKEN     = os.getenv("BOT_TOKEN", "").strip()
CHANNEL_ID    = int(os.getenv("CHANNEL_ID", "0") or 0)
WORKDIR       = Path(os.getenv("TEMP_DIR", "./downloads")).resolve()
MAX_UPLOAD_MB = int(os.getenv("MAX_UPLOAD_MB", "45"))
MAX_MEGA_MB   = int(os.getenv("MAX_MEGA_MB", "1500"))
MAX_UNZIP_MB  = int(os.getenv("MAX_UNZIP_MB", "1500"))
MAX_UNZIP_FILES = int(os.getenv("MAX_UNZIP_FILES", "500"))
MEGA_EMAIL    = (os.getenv("MEGA_EMAIL") or "").strip() or None
MEGA_PASSWORD = (os.getenv("MEGA_PASSWORD") or "").strip() or None
RUN_HEALTH_SERVER = os.getenv("RUN_HEALTH_SERVER", "1") == "1"
PORT          = int(os.getenv("PORT", "8080"))

MAX_PASSWORD_TRIES = 3   # after 3 wrong keys/passwords we give up politely
MAX_NESTED_DEPTH   = 3   # zip inside zip inside zip... stop at this depth
SWEEP_AFTER_HOURS  = 12  # sweeper deletes leftover temp folders older than this

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)-7s %(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)
logger = logging.getLogger("mega-bot")


# =============================================================================
# 3. SMALL HELPERS — link parsing, error classification, zip detection
# =============================================================================
# File links:  new style https://mega.nz/file/FILEID#KEY  /  old style #!ID!KEY
RE_FILE_WITH_KEY = re.compile(
    r"https?://(?:www\.)?(?:mega(?:\.co)?\.nz|mega\.io)/(?:#!|file/)"
    r"([A-Za-z0-9_-]{8})(?:!|#)([A-Za-z0-9_-]{8,64})",
    re.IGNORECASE,
)
RE_FILE_NO_KEY = re.compile(
    r"https?://(?:www\.)?(?:mega(?:\.co)?\.nz|mega\.io)/(?:#!|file/)"
    r"([A-Za-z0-9_-]{8})(?![A-Za-z0-9_-])",
    re.IGNORECASE,
)
# Folder links: new style /folder/ID#KEY  /  old style #F!ID!KEY
RE_FOLDER_FULL = re.compile(
    r"https?://(?:www\.)?(?:mega(?:\.co)?\.nz|mega\.io)/(?:#F!|folder/)"
    r"([A-Za-z0-9_-]{8})(?:!|#)([A-Za-z0-9_-]{8,64})",
    re.IGNORECASE,
)
RE_FOLDER_NO_KEY = re.compile(
    r"https?://(?:www\.)?(?:mega(?:\.co)?\.nz|mega\.io)/(?:#F!|folder/)"
    r"([A-Za-z0-9_-]{8})(?![A-Za-z0-9_-])",
    re.IGNORECASE,
)
RE_BARE_KEY = re.compile(r"^[A-Za-z0-9_-]{16,64}$")


class MegaTooBigError(Exception):
    """Raised when a Mega file/folder is bigger than MAX_MEGA_MB."""


def looks_like_zip(path):
    """Check the file's first bytes ('PK\\x03\\x04') — more reliable than the
    file name, because Mega file names can be anything."""
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"PK\x03\x04"
    except OSError:
        return False


def classify_mega_error(exc):
    """Turn a confusing exception into one of a few categories we can explain
    in plain English. Mega encrypts files on YOUR side, so the Mega server
    cannot say 'wrong key' — it just fails during decryption; we sniff the
    message to guess what happened."""
    # Folder-module errors map onto the same plain-English categories:
    if isinstance(exc, mega_folder.MegaFolderBadKey):
        return "badkey"
    if isinstance(exc, mega_folder.MegaFolderMissing):
        return "missing"
    if isinstance(exc, mega_folder.MegaFolderTooBig):
        return "toobig"
    if isinstance(exc, RequestError):
        code = getattr(exc, "code", None)
        if code == -9:   return "missing"      # file doesn't exist / was deleted
        if code == -11:  return "blocked"      # removed (often copyright takedown)
        if code == -17:  return "quota"        # Mega bandwidth quota exceeded
        if code in (-3, -4): return "busy"     # rate-limited, try later
        return "generic"
    text = str(exc).lower()
    if any(w in text for w in ("integrity", "decrypt", "mac", "wrong key", "utf-8")):
        return "badkey"
    if isinstance(exc, MegaTooBigError):
        return "toobig"
    if any(w in text for w in ("connection", "timeout", "ssl", "network")):
        return "network"
    return "generic"


def new_state():
    """A fresh per-chat 'job' record — this dict IS our little state machine."""
    return {
        "busy": False, "stage": None, "kind": "file",
        "file_id": None, "key": None, "folder_id": None,
        "job_dir": None, "downloaded": False, "download_path": None,
        "zips": [], "upload_list": [], "notes": [],
    }


# =============================================================================
# 4. THE BLOCKING WORK — runs inside worker threads (not the main bot loop)
# =============================================================================
def _new_mega_client():
    mega = Mega()
    if MEGA_EMAIL and MEGA_PASSWORD:
        return mega.login(MEGA_EMAIL, MEGA_PASSWORD)   # optional free account
    return mega.login()                                # anonymous session


def mega_download_sync(file_id, key, dest_dir):
    """Download ONE file from Mega into dest_dir (runs in a worker thread)."""
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    before = {p.name for p in dest_dir.iterdir()}      # snapshot: what's here now

    # Rebuild the OLD-style link, because mega.py's parser only understands it.
    url = f"https://mega.nz/#!{file_id}!{key}"
    client = _new_mega_client()
    client.download_url(url, dest_path=str(dest_dir), progress=False)

    new_files = [p for p in dest_dir.iterdir()
                 if p.is_file() and p.name not in before]
    if not new_files:
        raise RuntimeError("Mega finished but no file appeared (integrity failure)")
    path = max(new_files, key=lambda p: p.stat().st_mtime)  # the newest one

    size_mb = path.stat().st_size / (1024 * 1024)
    if size_mb <= 0:
        raise RuntimeError("Downloaded file is empty")
    if size_mb > MAX_MEGA_MB:
        raise MegaTooBigError(f"{path.name} is {size_mb:.0f} MB (limit {MAX_MEGA_MB} MB)")
    return path


def extract_zip_sync(zip_path, dest_dir, password=None):
    """Extract zip_path into dest_dir. Returns a status dict so the caller can
    decide: ask for a password? wrong password? too big? broken?"""
    with pyzipper.AESZipFile(str(zip_path)) as zf:     # normal AND AES zips
        infos = zf.infolist()
        if not infos:
            return {"status": "broken", "detail": "the zip has no files inside"}

        # Zip-bomb protection: peek at total uncompressed size BEFORE extracting.
        total_size = sum(i.file_size for i in infos)
        if total_size > MAX_UNZIP_MB * 1024 * 1024 or len(infos) > MAX_UNZIP_FILES:
            return {"status": "toobig",
                    "detail": f"{len(infos)} files, {total_size/1048576:.0f} MB uncompressed"}

        # Lowest bit of 'flag_bits' means "this entry is encrypted".
        encrypted = any(i.flag_bits & 0x1 for i in infos)
        if encrypted and not password:
            return {"status": "needs_password"}

        try:
            zf.extractall(str(dest_dir),
                          pwd=password.encode("utf-8") if password else None)
        except Exception as exc:
            msg = str(exc).lower()
            if "password" in msg or "encrypted" in msg:
                return {"status": "wrong_password"}
            return {"status": "broken", "detail": str(exc)[:200]}
        # zipfile also neutralises '../' tricks inside archives (zip-slip safety).
        return {"status": "ok"}


# =============================================================================
# 5. THE JOB ENGINE — the "pause and resume" logic (async)
# =============================================================================
async def say(bot, chat_id, text):
    """Send a message but never let a messaging hiccup crash the job."""
    try:
        await bot.send_message(chat_id=chat_id, text=text)
    except TelegramError as e:
        logger.warning("Could not send message to %s: %s", chat_id, e)


async def finish_job(context, state):
    """Requirement 5: cleanup. Called whenever a job truly ends."""
    if state.get("job_dir"):
        shutil.rmtree(state["job_dir"], ignore_errors=True)
        logger.info("Cleaned up %s", state["job_dir"])
    context.user_data["state"] = new_state()   # fresh state → user can start over


async def process_job(update, context):
    """Runs one full job: download → zip loop → upload → summary.
    It can PAUSE (asking for a key or password) and be RESUMED — when you
    answer, on_text() calls process_job() again and the state flags say
    exactly where to continue."""
    state = context.user_data["state"]
    chat_id = update.effective_chat.id
    bot = context.bot
    state["stage"] = None          # no longer waiting for user input
    uploaded = 0

    try:
        # ------------------------------------------------------------------
        # PHASE 1 — download from Mega. Handles files AND folders.
        # ------------------------------------------------------------------
        if not state["downloaded"]:
            if state["kind"] == "folder":
                await say(bot, chat_id,
                          "📂 Opening your Mega folder and listing the files…")
            else:
                await say(bot, chat_id,
                          "⏳ Downloading from Mega… this can take a while.")
            try:
                if state["kind"] == "folder":
                    paths, folder_notes = await asyncio.to_thread(
                        mega_folder.download_folder_sync,
                        state["folder_id"], state["key"], state["job_dir"],
                        MAX_UNZIP_FILES, MAX_MEGA_MB,
                    )
                    state["notes"].extend(folder_notes)
                else:
                    path = await asyncio.to_thread(
                        mega_download_sync, state["file_id"], state["key"], state["job_dir"]
                    )
                    paths = [path]
            except Exception as exc:
                kind = classify_mega_error(exc)
                logger.info("Mega download failed (%s): %s", kind, exc)
                              if kind == "badkey" and isinstance(exc, mega_folder.MegaFolderDebugError):
                    await say(bot, chat_id,
                              "🔬 DEBUG DATA — copy this ENTIRE message and send it "
                              "to the developer:\n" + str(exc)[:3000])
                if kind == "badkey":
                    state["stage"] = "mega_wait_key"     # PAUSE: ask for the key
                    thing = "folder" if state["kind"] == "folder" else "link"
                    await say(bot, chat_id,
                        f"🔑 Mega rejected that {thing} — the decryption key looks wrong.\n"
                        "Please paste the key (the part after the # in the full link), "
                        "or paste the whole link again. Or send /cancel.")
                    return                                # paused, NOT cleaned up
                if kind == "missing":
                    await say(bot, chat_id,
                        "😕 Mega says that link doesn't exist — it may have been deleted, "
                        "or the link is incomplete. Send /cancel and try another link.")
                elif kind == "blocked":
                    await say(bot, chat_id,
                        "🚫 Mega refused to share that (it was removed or blocked). I can't download it.")
                elif kind == "quota":
                    await say(bot, chat_id,
                        "🚦 Mega's download limit for this server is used up. Try again in a few hours.")
                elif kind == "busy":
                    await say(bot, chat_id,
                        "🚦 Mega is rate-limiting us. Please try again in a minute.")
                elif kind == "network":
                    await say(bot, chat_id,
                        "🌐 The connection to Mega dropped. Check the internet and send /cancel, then try again.")
                elif kind == "toobig":
                    await say(bot, chat_id,
                        f"🐘 That's too big for this server (limit: {MAX_MEGA_MB} MB). Nothing was kept.")
                else:
                    await say(bot, chat_id,
                        "😬 Something unexpected went wrong while downloading. "
                        "Please send /cancel and try again.")
                                  if isinstance(exc, mega_folder.MegaFolderDebugError):
                    await say(bot, chat_id,
                              "🔬 DEBUG DATA — copy this ENTIRE message and send it "
                              "to the developer:\n" + str(exc)[:3000])
                await finish_job(context, state)
                return

            # Success! Remember everything, decide: zip or direct upload?
            state["downloaded"] = True
            state["download_path"] = paths[0] if paths else None
            for path in paths:
                if looks_like_zip(path):
                    state["zips"].append({"path": path, "depth": 0,
                                          "password": None, "tries": 0})
                else:
                    state["upload_list"].append(path)
            if state["kind"] == "folder":
                await say(bot, chat_id,
                          f"✅ Downloaded {len(paths)} file(s) from the folder.")
            else:
                await say(bot, chat_id,
                          f"✅ Downloaded {paths[0].name} "
                          f"({paths[0].stat().st_size/1048576:.1f} MB)")

        # ------------------------------------------------------------------
        # PHASE 2 — the zip loop, pauses to ask passwords
        # ------------------------------------------------------------------
        while state["zips"]:
            item = state["zips"][0]           # peek (don't pop — we may pause)
            zpath, depth = item["path"], item["depth"]
            await say(bot, chat_id, f"📦 Opening archive {zpath.name}…")

            before = {str(p) for p in state["job_dir"].rglob("*")}
            result = await asyncio.to_thread(
                extract_zip_sync, zpath, state["job_dir"], item["password"]
            )
            status = result["status"]

            if status == "needs_password":
                state["stage"] = "zip_wait_password"      # PAUSE
                await say(bot, chat_id,
                          f"🔒 {zpath.name} is password-protected.\n"
                          "Please send the zip password, or /cancel to stop.")
                return
            if status == "wrong_password":
                item["tries"] += 1
                if item["tries"] < MAX_PASSWORD_TRIES:
                    state["stage"] = "zip_wait_password"  # PAUSE and re-ask
                    await say(bot, chat_id,
                              f"❌ That password didn't work for {zpath.name} "
                              f"(try {item['tries']}/{MAX_PASSWORD_TRIES}).\n"
                              "Send the password again, or /cancel.")
                    return
                state["notes"].append(
                    f"Wrong password 3× for {zpath.name} — I'll send the zip as a file instead.")
                state["upload_list"].append(zpath)
                state["zips"].pop(0)
                continue
            if status == "toobig":
                state["notes"].append(
                    f"{zpath.name} unpacks to {result.get('detail')} — over my safety limit "
                    f"({MAX_UNZIP_MB} MB / {MAX_UNZIP_FILES} files), so I skipped unpacking "
                    "and will send the zip itself if it fits.")
                state["upload_list"].append(zpath)
                state["zips"].pop(0)
                continue
            if status == "broken":
                state["notes"].append(
                    f"{zpath.name} seems corrupted or is not a real zip "
                    f"({result.get('detail')}). Sending it as-is instead.")
                state["upload_list"].append(zpath)
                state["zips"].pop(0)
                continue

            # ---- success! ----
            state["zips"].pop(0)
            zpath.unlink()   # save disk: the zip is no longer needed
            after = {str(p) for p in state["job_dir"].rglob("*")}
            new_files = [Path(p) for p in after - before if Path(p).is_file()]

            inner_zips = [p for p in new_files if looks_like_zip(p)]
            plain = [p for p in new_files if p not in inner_zips]
            state["upload_list"].extend(plain)

            if inner_zips:   # nested zips: handle + clearly report
                for z in inner_zips:
                    if depth + 1 <= MAX_NESTED_DEPTH:
                        state["zips"].append({"path": z, "depth": depth + 1,
                                              "password": item["password"], "tries": 0})
                        await say(bot, chat_id,
                                  f"🪆 {zpath.name} contained a nested zip: {z.name} — "
                                  "I'll try to open it too (same password first).")
                    else:
                        state["notes"].append(
                            f"Zip-in-zip-in-zip! {z.name} is deeper than {MAX_NESTED_DEPTH} "
                            "levels, so I'll send it as a file without unpacking.")
                        state["upload_list"].append(z)

        # ------------------------------------------------------------------
        # PHASE 3 — upload everything to the private channel (requirement 4)
        # ------------------------------------------------------------------
        if state["upload_list"]:
            await say(bot, chat_id,
                      f"🚀 Uploading {len(state['upload_list'])} file(s) to your channel…")
        for path in list(state["upload_list"]):
            if state.get("cancel"):        # user hit /cancel mid-upload
                break
            size_mb = path.stat().st_size / 1048576
            if size_mb > MAX_UPLOAD_MB:
                state["notes"].append(
                    f"⚠️ Skipped {path.name}: {size_mb:.0f} MB is larger than Telegram "
                    f"bots can send ({MAX_UPLOAD_MB} MB limit).")
                continue
            try:
                await bot.send_chat_action(chat_id=chat_id,
                                           action=ChatAction.UPLOAD_DOCUMENT)
                # Long timeouts matter: a 45 MB upload can take minutes.
                await bot.send_document(
                    chat_id=CHANNEL_ID,
                    document=str(path),
                    filename=path.name,
                    caption=f"{path.name} ({size_mb:.1f} MB)",
                    read_timeout=600, write_timeout=600,
                    connect_timeout=60, pool_timeout=60,
                )
                uploaded += 1
            except TelegramError as e:
                text = str(e).lower()
                if "not a member" in text or "chat not found" in text or "forbidden" in text:
                    state["notes"].append(
                        "🚫 I could not post to the channel. Check that: (1) the bot was "
                        "added to the channel as an ADMIN with 'Post messages' permission, "
                        "(2) CHANNEL_ID in .env is the channel's ID (starts with -100…).")
                    break                     # no point retrying every file
                if "too large" in text or "entity too large" in text:
                    state["notes"].append(f"⚠️ Telegram refused {path.name} (too large).")
                else:
                    state["notes"].append(f"⚠️ Upload hiccup for {path.name}: {e}")
            finally:
                path.unlink(missing_ok=True)  # tidy as we go, not just at the end

        # ------------------------------------------------------------------
        # PHASE 4 — friendly summary back to the user
        # ------------------------------------------------------------------
        lines = [f"📊 Done! Uploaded {uploaded} file(s) to your channel."]
        for note in state["notes"]:
            lines.append(note)
        await say(bot, chat_id, "\n".join(lines) or "✅ Finished!")

    finally:
        # If we PAUSED (waiting for a key/password), keep everything for resume.
        if state.get("stage") is None:
            await finish_job(context, state)


# =============================================================================
# 6. COMMAND & MESSAGE HANDLERS
# =============================================================================
WELCOME = (
    "👋 Hi! I'm your Mega → Telegram helper.\n\n"
    "Send me a Mega FILE or FOLDER link.\n"
    "• File link (…/file/AbCdEfGh#key): downloaded, unzipped if needed, posted "
    "to your channel.\n"
    "• Folder link (…/folder/AbCdEfGh#key): every file inside gets downloaded "
    "and posted too.\n"
    "• /cancel stops the current job and cleans up.\n\n"
    "💡 Tip: forward any message from your channel to me and I'll tell you the "
    "ID to put in .env!"
)

async def cmd_start(update, context):
    """/start and /help — show the welcome text."""
    await update.message.reply_text(WELCOME)

async def cmd_id(update, context):
    """/id — print the current chat's ID (handy when setting up CHANNEL_ID)."""
    chat = update.effective_chat
    await update.message.reply_text(
        f"This chat's ID is: {chat.id}\nType: {chat.type}"
    )

async def cmd_cancel(update, context):
    """/cancel — let the user stop and start over easily."""
    state = context.user_data.get("state") or {}
    state["cancel"] = True              # running job checks this between steps
    if state.get("job_dir"):
        shutil.rmtree(state["job_dir"], ignore_errors=True)
    context.user_data["state"] = new_state()
    await update.message.reply_text(
        "🛑 Cancelled and cleaned up.\nSend /start or paste a new Mega link whenever you like."
    )

async def on_text(update, context):
    """Every normal (non-command) text message lands here — the dispatcher
    that keeps our little state machine moving."""
    msg = update.message
    text = (msg.text or "").strip()

    # 0) Did the user FORWARD a message from a channel? Teach them the ID.
    origin = getattr(msg, "forward_origin", None)
    if isinstance(origin, MessageOriginChannel) and origin.chat is not None:
        await msg.reply_text(
            f"💡 That message came from channel ID:\n{origin.chat.id}\n\n"
            f"Put it in .env as:  CHANNEL_ID={origin.chat.id}"
        )
        return

    state = context.user_data.setdefault("state", new_state())

    # 1) Busy with no pending question? Politely refuse parallel jobs.
    if state["busy"] and state["stage"] is None:
        await msg.reply_text(
            "⏳ I'm still working on your last request.\n"
            "Send /cancel to stop it, or wait a moment."
        )
        return

    # 2) We asked for the Mega key earlier → this message is the answer.
    if state["stage"] == "mega_wait_key":
        m_file = RE_FILE_WITH_KEY.search(text)     # they pasted a full link again
        if m_file:
            state["file_id"], state["key"] = m_file.group(1), m_file.group(2)
        elif RE_BARE_KEY.match(text):              # they sent just the key
            state["key"] = text
        else:
            await msg.reply_text(
                "🤔 That didn't look like a Mega key.\nA key is a long code of letters, "
                "numbers, dashes and underscores — the part after the # in your link. "
                "Try again, or /cancel.")
            return
        await process_job(update, context)         # RESUME the job
        return

    # 3) We asked for a zip password earlier → this message is the answer.
    if state["stage"] == "zip_wait_password":
        if state["zips"]:
            state["zips"][0]["password"] = text[:128]
        await process_job(update, context)         # RESUME the job
        return

    # 4) Fresh start: folder link WITH key → go!
    m_folder = RE_FOLDER_FULL.search(text)
    if m_folder:
        state = new_state()
        state["busy"] = True
        state["kind"] = "folder"
        state["folder_id"] = m_folder.group(1)
        state["key"] = m_folder.group(2)
        state["job_dir"] = WORKDIR / f"chat_{update.effective_chat.id}_{int(time.time())}"
        context.user_data["state"] = state
        await process_job(update, context)
        return

    # Folder link WITHOUT key → we need the whole link (with the #key part)
    if RE_FOLDER_NO_KEY.search(text):
        await msg.reply_text(
            "🔑 That folder link is missing its key (the part after the #).\n"
            "Please copy the COMPLETE folder link — it should look like:\n"
            "https://mega.nz/folder/AbCdEfGh#SomeKeyHere"
        )
        return

    # File link WITH key → go!
    m = RE_FILE_WITH_KEY.search(text)
    if m:
        state = new_state()
        state["busy"] = True
        state["file_id"], state["key"] = m.group(1), m.group(2)
        state["job_dir"] = WORKDIR / f"chat_{update.effective_chat.id}_{int(time.time())}"
        context.user_data["state"] = state
        await process_job(update, context)
        return

    # File link WITHOUT key → pause & ask
    m = RE_FILE_NO_KEY.search(text)
    if m:
        state = new_state()
        state["busy"] = True
        state["file_id"] = m.group(1)
        state["stage"] = "mega_wait_key"
        state["job_dir"] = WORKDIR / f"chat_{update.effective_chat.id}_{int(time.time())}"
        context.user_data["state"] = state
        await msg.reply_text(
            "🔑 Your link is missing its decryption key (the part after the #).\n"
            "I can still download it if you send me the key: open the original "
            "share, copy the full link, and paste the code after the # here."
        )
        return

    await msg.reply_text(WELCOME)                  # random text → help

async def on_error(update, context):
    """Last-resort safety net: log the traceback, apologise in plain English."""
    logger.error("Unhandled error", exc_info=context.error)
    if isinstance(update, Update) and update.effective_chat:
        try:
            await context.bot.send_message(
                update.effective_chat.id,
                "😬 Something broke on my side (it was logged). "
                "Please try again, or send /cancel to reset.",
            )
        except TelegramError:
            pass


# =============================================================================
# 7. BACKGROUND JOBS — safety sweeper + tiny health-check web server
# =============================================================================
async def sweep_old_dirs(context):
    """Runs every 30 minutes: deletes temp folders older than 12 hours.
    Only matters after crashes/restarts — normal jobs always clean up."""
    now = time.time()
    if not WORKDIR.exists():
        return
    for child in WORKDIR.iterdir():
        if child.is_dir() and now - child.stat().st_mtime > SWEEP_AFTER_HOURS * 3600:
            shutil.rmtree(child, ignore_errors=True)
            logger.info("Sweeper removed leftover dir %s", child.name)

def start_health_server(port):
    """A tiny web server answering 'bot is running' — free hosts (Hugging
    Face, Render) keep bots awake when this gets pinged by UptimeRobot."""
    class PingHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"bot is running")
        def log_message(self, *args):
            pass
    try:
        server = ThreadingHTTPServer(("0.0.0.0", port), PingHandler)
        threading.Thread(target=server.serve_forever, daemon=True,
                         name="health-server").start()
        logger.info("Health-check web server listening on port %s", port)
    except OSError as e:
        logger.warning("Could not start health server on port %s: %s", port, e)


# =============================================================================
# 8. MAIN — validate config, wire everything together, start polling
# =============================================================================
def main():
    if not BOT_TOKEN:
        raise SystemExit(
            "ERROR: BOT_TOKEN is missing.\n"
            "→ Copy .env.example to .env and paste the token @BotFather gave you.")
    if not CHANNEL_ID:
        raise SystemExit(
            "ERROR: CHANNEL_ID is missing.\n"
            "→ Add your channel's ID (like -1001234567890) to .env. "
            "Tip: forward a channel message to your bot and it will tell you!")
    if CHANNEL_ID > 0:
        logger.warning("CHANNEL_ID is positive — channels/supergroups usually "
                       "start with -100. Double-check it.")

    WORKDIR.mkdir(parents=True, exist_ok=True)

    app = Application.builder().token(BOT_TOKEN).build()
    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("help", cmd_start))
    app.add_handler(CommandHandler("cancel", cmd_cancel))
    app.add_handler(CommandHandler("id", cmd_id))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, on_text))
    app.add_error_handler(on_error)

    app.job_queue.run_repeating(sweep_old_dirs, interval=1800, first=120)

    if RUN_HEALTH_SERVER:
        start_health_server(PORT)

    logger.info("🤖 Bot is starting — press Ctrl+C to stop.")
    app.run_polling(allowed_updates=Update.ALL_TYPES, drop_pending_updates=True)


if __name__ == "__main__":
    main()
