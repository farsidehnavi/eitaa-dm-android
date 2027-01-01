"""Eitaa DM dashboard: scan all private chats of one account, pick recipients, bulk-send one message.

Run:  DASH_PASSWORD=yourpass uvicorn app:app --host 127.0.0.1 --port 8099
"""
import asyncio
import csv
import io
import json
import os
import random
import mimetypes
import re
import secrets
import shutil
import sqlite3
import stat
import time
from contextlib import asynccontextmanager
from pathlib import Path

from typing import Optional

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel

import fnceitaa.session_crypto as session_crypto
from fnceitaa import AccountClient, AccountPeer, PeerKind
from fnceitaa.account_peers import peer_key
from fnceitaa.enums import MediaKind
from fnceitaa.errors import (AccountRPCError, AuthenticationError, PasswordRequiredError, PeerResolveError,
                             SendMessageUncertainError, SessionRevokedError)

BASE = Path(__file__).parent
DATA = Path(os.environ.get("DATA_DIR", BASE / "data"))
DATA.mkdir(parents=True, exist_ok=True)
SESSION_FILE = DATA / "account.eitaa"
MEDIA_DIR = DATA / "media"
STATIC_DIR = Path(os.environ.get("STATIC_DIR", BASE / "static"))
DB_FILE = DATA / "dashboard.db"
PASSWORD = os.environ.get("DASH_PASSWORD", "")
if not PASSWORD:
    raise SystemExit("Set DASH_PASSWORD before starting, e.g. DASH_PASSWORD=mypass uvicorn app:app")


# ---------------------------------------------------------------- session key storage
# fnceitaa wants a desktop keyring to protect the login file. A server has none,
# so keep the key in a private file (chmod 600) next to the session instead.
class FileKeyring:
    def __init__(self, path: Path):
        self.path = path

    def _load(self):
        try:
            return json.loads(self.path.read_text())
        except (OSError, ValueError):
            return {}

    def get_password(self, service, name):
        return self._load().get(f"{service}:{name}")

    def set_password(self, service, name, value):
        data = self._load()
        data[f"{service}:{name}"] = value
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data))
        os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
        os.replace(tmp, self.path)


_keyring = FileKeyring(DATA / "keystore.json")
session_crypto._keyring_backend = lambda: _keyring


class Client(AccountClient):
    """AccountClient plus a raw dialog-page request (the library's own paging stops on
    people Eitaa gives no access hash for, e.g. deleted accounts)."""

    async def raw_page(self, anchor, folder=None):
        params = {"offset_date": anchor["date"] if anchor else 0, "offset_id": anchor["id"] if anchor else 0,
                  "offset_peer": (anchor or {}).get("peer") or {"_": "inputPeerEmpty"}, "limit": 100, "hash": 0}
        if anchor is not None:
            params["exclude_pinned"] = True
        if folder is not None:
            params["folder_id"] = folder
        async with self._lock:
            self._require_authorized()
            value = (await self._read_rpc("messages.getDialogs", params)).result
            if not isinstance(value, dict) or value.get("_") not in ("messages.dialogs", "messages.dialogsSlice"):
                raise RuntimeError("پاسخ غیرمنتظره از ایتا هنگام گرفتن فهرست چت‌ها")
            self._cache_entities(value["users"] + value["chats"])
        return value


    async def raw_search_global(self, term, rate=0, peer=None, msg_id=0, ext=True):
        """One page (up to 100) of messages anywhere in the account that contain the word.
        ext=True uses Eitaa's own messages.searchGlobalExt (what its web app uses); ext=False the standard
        Telegram-style messages.searchGlobal, which Eitaa's server may refuse (INVALID_CONSTRUCTOR)."""
        if ext:
            method = "messages.searchGlobalExt"
            params = {"flags": 0, "q": term, "offset_date": rate, "offset_peer": peer or {"_": "inputPeerEmpty"},
                      "offset_id": msg_id, "limit": 100}
        else:
            method = "messages.searchGlobal"
            params = {"q": term, "filter": {"_": "inputMessagesFilterEmpty"}, "min_date": 0, "max_date": 0,
                      "offset_rate": rate, "offset_peer": peer or {"_": "inputPeerEmpty"}, "offset_id": msg_id, "limit": 100}
        async with self._lock:
            self._require_authorized()
            value = (await self._read_rpc(method, params)).result
            if not isinstance(value, dict) or "messages" not in value:
                raise RuntimeError("پاسخ غیرمنتظره از ایتا هنگام جستجوی کلمه")
            self._cache_entities(value.get("users", []) + value.get("chats", []))
        return value

    async def raw_search_peer(self, peer, term):
        """messages.search inside one chat: do any messages contain the word? (asks for one, reads the count)"""
        params = {"peer": peer, "q": term, "filter": {"_": "inputMessagesFilterEmpty"}, "min_date": 0, "max_date": 0,
                  "offset_id": 0, "add_offset": 0, "limit": 1, "max_id": 0, "min_id": 0, "hash": 0}
        async with self._lock:
            self._require_authorized()
            value = (await self._read_rpc("messages.search", params)).result
            if not isinstance(value, dict) or "messages" not in value:
                raise RuntimeError("پاسخ غیرمنتظره از ایتا هنگام جستجوی کلمه")
        return value


# ---------------------------------------------------------------- database
db = sqlite3.connect(DB_FILE, check_same_thread=False)
db.row_factory = sqlite3.Row
db.execute("PRAGMA journal_mode=WAL")
db.executescript("""
CREATE TABLE IF NOT EXISTS contacts(
  id INTEGER PRIMARY KEY, access_hash INTEGER, name TEXT DEFAULT '', username TEXT,
  phone TEXT, last_date INTEGER DEFAULT 0, unread INTEGER DEFAULT 0, is_contact INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS kv(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS keyword_hits(term TEXT, contact_id INTEGER, PRIMARY KEY(term, contact_id));
CREATE TABLE IF NOT EXISTS keyword_done(term TEXT, contact_id INTEGER, PRIMARY KEY(term, contact_id));
CREATE TABLE IF NOT EXISTS batches(
  n INTEGER PRIMARY KEY, status TEXT, chats INTEGER DEFAULT 0, people INTEGER DEFAULT 0, newest INTEGER, oldest INTEGER,
  end_anchor TEXT, final INTEGER DEFAULT 0, note TEXT DEFAULT '', scanned_at INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS campaigns(
  id INTEGER PRIMARY KEY AUTOINCREMENT, text TEXT, created INTEGER, status TEXT,
  delay_min REAL, delay_max REAL, note TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS sends(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, campaign_id INTEGER, contact_id INTEGER,
  status TEXT DEFAULT 'pending', error TEXT DEFAULT '', ts INTEGER DEFAULT 0,
  UNIQUE(campaign_id, contact_id));
CREATE INDEX IF NOT EXISTS sends_c ON sends(campaign_id, status);
CREATE INDEX IF NOT EXISTS sends_contact ON sends(contact_id, status);
""")
for _ddl in ("ALTER TABLE contacts ADD COLUMN batch INTEGER",
             "ALTER TABLE campaigns ADD COLUMN kind TEXT DEFAULT 'text'",
             "ALTER TABLE campaigns ADD COLUMN media TEXT",
             "ALTER TABLE campaigns ADD COLUMN saved_id INTEGER",
             "ALTER TABLE campaigns ADD COLUMN show_label INTEGER DEFAULT 0",
             "ALTER TABLE sends ADD COLUMN name TEXT",
             "ALTER TABLE sends ADD COLUMN username TEXT",
             "ALTER TABLE sends ADD COLUMN phone TEXT"):
    try:
        db.execute(_ddl)
    except sqlite3.OperationalError:
        pass  # column already there
db.commit()


def kv_get(key, default=None):
    row = db.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
    return json.loads(row[0]) if row else default


def kv_set(key, value):
    db.execute("INSERT INTO kv(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
               (key, json.dumps(value)))
    db.commit()


# ---------------------------------------------------------------- global state
client: Client | None = None
login = {"step": "idle", "phone": "", "error": ""}  # idle | code | password
scan = {"state": "idle", "batch": None, "seen": 0, "total": 0, "saved": 0, "skipped": 0, "note": "", "stop": False}
scan_task = None
BATCH = int(os.environ.get("BATCH_SIZE", 1000))
sender = {"task": None, "campaign": None, "note": ""}
run_event = asyncio.Event()
stop_event = asyncio.Event()
me_cache = {}


def new_client():
    return Client(str(SESSION_FILE), auto_login=False)


@asynccontextmanager
async def lifespan(app):
    global client
    client = new_client()
    try:
        await client.connect()
        if client.is_authorized:
            me_cache.update(await client.get_me())
    except Exception as exc:  # offline at boot etc.; the dashboard shows the error
        login["error"] = f"Could not connect: {exc}"
    # a campaign left running when the server stopped comes back paused
    db.execute("UPDATE campaigns SET status='paused', note='سرور دوباره راه‌اندازی شد؛ «ادامه» را بزنید' WHERE status='running'")
    db.execute("UPDATE batches SET status='stopped', note='سرور دوباره راه‌اندازی شد؛ این دسته را دوباره اسکن کنید' WHERE status='running'")
    db.commit()
    yield
    for t in (sender["task"],):
        if t:
            t.cancel()


class NoStore:
    """Plain ASGI middleware: API answers are never cached by the browser or web view (streams are left alone)."""
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not scope["path"].startswith("/api/"):
            return await self.app(scope, receive, send)

        async def send_no_store(message):
            if message["type"] == "http.response.start":
                headers = [(k, v) for k, v in message.get("headers", []) if k.lower() != b"cache-control"]
                headers.append((b"cache-control", b"no-store"))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_no_store)


app = FastAPI(lifespan=lifespan)
app.add_middleware(NoStore)
security = HTTPBasic()


def auth(creds: HTTPBasicCredentials = Depends(security)):
    if not secrets.compare_digest(creds.password.encode(), PASSWORD.encode()):
        raise HTTPException(401, "رمز اشتباه است", headers={"WWW-Authenticate": "Basic"})


def need_login():
    if client is None or not client.is_authorized:
        raise HTTPException(409, "ابتدا وارد ایتا شوید")


FA_RPC = {
    "PHONE_CODE_INVALID": "کد واردشده اشتباه است",
    "PHONE_CODE_EXPIRED": "کد منقضی شده، دوباره کد بگیرید",
    "PHONE_NUMBER_INVALID": "شماره تلفن نامعتبر است",
    "PASSWORD_HASH_INVALID": "رمز دومرحله‌ای اشتباه است",
    "USER_PRIVACY_RESTRICTED": "تنظیمات حریم خصوصی این شخص اجازه ارسال نمی‌دهد",
    "USER_IS_BLOCKED": "این شخص شما را مسدود کرده است",
    "INPUT_USER_DEACTIVATED": "حساب این شخص حذف شده است",
    "USER_DEACTIVATED": "حساب این شخص حذف شده است",
    "CHAT_WRITE_FORBIDDEN": "اجازه ارسال به این چت وجود ندارد",
    "PEER_FLOOD": "ایتا ارسال را محدود کرده است",
    "MESSAGE_ID_INVALID": "پیام منبع پیدا نشد",
    "INVALID_CONSTRUCTOR": "ایتا این نوع درخواست را قبول نکرد",
}


def fa_rpc(rpc_type):
    """Farsi text for a known Eitaa error code, with the raw code kept in brackets for support."""
    return f"{FA_RPC[rpc_type]} ({rpc_type})" if rpc_type in FA_RPC else str(rpc_type)


def rpc_msg(exc):
    t = getattr(exc, "rpc_type", None)
    return fa_rpc(t) if t else str(exc)


# ---------------------------------------------------------------- status + login
@app.get("/", dependencies=[Depends(auth)])
async def index():
    return FileResponse(STATIC_DIR / "index.html")


def contact_counts():
    r = db.execute("SELECT COUNT(*) n, SUM(phone IS NOT NULL AND phone!='') p FROM contacts").fetchone()
    return {"contacts": r["n"] or 0, "with_phone": r["p"] or 0}


@app.get("/api/status", dependencies=[Depends(auth)])
async def status():
    return {
        "logged_in": bool(client and client.is_authorized),
        "me": {"name": " ".join(filter(None, [me_cache.get("first_name"), me_cache.get("last_name")])),
               "phone": me_cache.get("phone"), "username": me_cache.get("username")} if me_cache else None,
        "login": login,
        "scan": {k: v for k, v in scan.items() if k != "stop"},
        "batch_size": BATCH,
        "keyword": {k: v for k, v in kw.items() if k != "stop"},
        "keyword_terms": keyword_terms(),
        **contact_counts(),
    }


class PhoneIn(BaseModel):
    phone: str


class CodeIn(BaseModel):
    code: str


class PasswordIn(BaseModel):
    password: str


@app.post("/api/login/phone", dependencies=[Depends(auth)])
async def login_phone(body: PhoneIn):
    global client
    if client.is_authorized:
        raise HTTPException(409, "قبلاً وارد شده‌اید")
    if login["step"] != "idle":  # drop a half-finished attempt
        client = new_client()
        await client.connect()
    try:
        await client.request_code(body.phone)
    except Exception as exc:
        login["error"] = rpc_msg(exc)
        raise HTTPException(400, login["error"])
    login.update(step="code", phone=body.phone, error="")
    return {"ok": True}


async def finish_login():
    me_cache.clear()
    me_cache.update(await client.get_me())
    login.update(step="idle", error="")


@app.post("/api/login/code", dependencies=[Depends(auth)])
async def login_code(body: CodeIn):
    try:
        await client.sign_in(body.code.strip())
    except PasswordRequiredError:
        login.update(step="password", error="")
        return {"need_password": True}
    except Exception as exc:
        login["error"] = rpc_msg(exc)
        raise HTTPException(400, login["error"])
    await finish_login()
    return {"ok": True}


@app.post("/api/login/password", dependencies=[Depends(auth)])
async def login_password(body: PasswordIn):
    try:
        await client.sign_in_password(body.password)
    except Exception as exc:
        login["error"] = rpc_msg(exc)
        raise HTTPException(400, login["error"])
    await finish_login()
    return {"ok": True}


@app.post("/api/logout", dependencies=[Depends(auth)])
async def logout():
    """Forget the login on this server. Contacts and campaign history stay."""
    global client
    if sender["task"] and not sender["task"].done():
        raise HTTPException(409, "ابتدا کمپین در حال اجرا را متوقف کنید")
    scan["stop"] = True
    await client.disconnect()
    SESSION_FILE.unlink(missing_ok=True)
    me_cache.clear()
    login.update(step="idle", phone="", error="")
    client = new_client()
    await client.connect()
    return {"ok": True}


# ---------------------------------------------------------------- batches
async def anchor_for(r):
    """Anchor on one saved chat exactly like normal paging (date + newest message id + chat)."""
    peer = AccountPeer(r["id"], PeerKind.USER, r["access_hash"], r["name"] or "")
    msg = (await client.get_history_page(peer, limit=1)).messages[0]
    if msg.date and 0 < msg.id < 2**31 and msg.date < 2**31:
        return {"date": msg.date, "id": msg.id, "peer": peer.to_input_peer()}
    raise ValueError("no usable newest message")


def ingest(value, items, batch):
    """Save the people in these dialogs. Returns (unpinned dialogs, people saved, message dates)."""
    dates = {}
    for m in value.get("messages", []):
        if m.get("_") in ("message", "messageService"):
            try:
                dates[(peer_key(m["peer_id"]), m["id"])] = m.get("date", 0)
            except Exception:
                pass
    users = {u["id"]: u for u in value.get("users", []) if isinstance(u, dict) and u.get("_") == "user"}
    rows, unpinned, stamps = [], [], []
    for item in items:
        try:
            key = peer_key(item["peer"])
        except Exception:
            scan["skipped"] += 1
            continue
        top = item.get("top_message", 0)
        date = dates.get((key, top), 0)
        if date:
            stamps.append(date)
        p = client._peers.get(key)
        if not item.get("pFlags", {}).get("pinned"):
            unpinned.append((top, date, p))
        user = users.get(key[1]) if key[0] == PeerKind.USER else None
        flags = (user or {}).get("pFlags", {})
        if (user is None or p is None or p.is_self or flags.get("bot") or flags.get("deleted")
                or p.access_hash is None or p.is_min):
            scan["skipped"] += 1
            continue
        phone = user.get("phone")
        rows.append((p.id, p.access_hash, p.title or "", p.username, str(phone) if phone else None, date,
                     item.get("unread_count", 0), 1 if (flags.get("contact") or flags.get("mutual_contact")) else 0,
                     batch))
    upsert_contacts(rows)
    return unpinned, len(rows), stamps


def upsert_contacts(rows):
    db.executemany("""INSERT INTO contacts(id,access_hash,name,username,phone,last_date,unread,is_contact,batch)
        VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET access_hash=excluded.access_hash,
        name=excluded.name, username=excluded.username, phone=COALESCE(excluded.phone, contacts.phone),
        last_date=excluded.last_date, unread=excluded.unread, is_contact=excluded.is_contact,
        batch=COALESCE(excluded.batch, contacts.batch)""", rows)
    db.commit()


def next_anchor(unpinned, prev):
    """Where the next page starts. Walk back from the last chat to one Eitaa lets us point at;
    chats in between are simply read again (saving them twice is harmless)."""
    for top, date, p in reversed(unpinned):
        if not date or not 0 < top < 2**31 or date >= 2**31 or p is None:
            continue
        try:
            anchor = {"date": date, "id": top, "peer": p.to_input_peer()}
        except Exception:
            continue
        if anchor != prev:
            return anchor
    for top, date, p in reversed(unpinned):  # nothing pointable: continue by date alone
        if date and 0 < top < 2**31 and date < 2**31:
            anchor = {"date": date, "id": top, "peer": None}
            return anchor if anchor != prev else None
    return None


def set_batch(n, **fields):
    cols = ", ".join(f"{k}=?" for k in fields)
    db.execute(f"UPDATE batches SET {cols} WHERE n=?", (*fields.values(), n))
    db.commit()


async def run_batch(n):
    """Read chats BATCH*(n-1)+1 .. BATCH*n. Returns True when the batch finished."""
    prev = db.execute("SELECT end_anchor FROM batches WHERE n=?", (n - 1,)).fetchone() if n > 1 else None
    anchor = json.loads(prev["end_anchor"]) if prev else None
    scan.update(state="running", batch=n, seen=0, saved=0, skipped=0, note="")
    db.execute("INSERT INTO batches(n,status,note) VALUES(?,'running','') "
               "ON CONFLICT(n) DO UPDATE SET status='running', note=''", (n,))
    db.commit()
    chats = people = 0
    stamps, final, end_anchor, counted = [], False, None, set()
    try:
        while True:
            if scan["stop"]:
                set_batch(n, status="stopped", note="متوقف شد. برای تکرار، این دسته را دوباره اسکن کنید.")
                scan["state"] = "stopped"
                return False
            try:
                value = await client.raw_page(anchor)
            except AccountRPCError as exc:
                if exc.retry_after:
                    scan["note"] = f"ایتا خواست {exc.retry_after} ثانیه صبر کنیم، در حال انتظار..."
                    await asyncio.sleep(exc.retry_after + 1)
                    scan["note"] = ""
                    continue
                raise
            if isinstance(value.get("count"), int) and value["count"] > 0:
                scan["total"] = value["count"]
                kv_set("total_chats", value["count"])
            all_items = []  # chats we have not counted yet (a page can re-read a few after stepping back)
            for d in value["dialogs"]:
                if d.get("_") != "dialog":
                    continue
                try:
                    key = peer_key(d["peer"])
                except Exception:
                    key = None
                if key is None or key not in counted:
                    all_items.append((key, d))
            items = [d for _, d in all_items[:max(BATCH - chats, 0)]]
            counted.update(k for k, _ in all_items[:len(items)])
            all_items = [d for _, d in all_items]
            unpinned, saved, st = ingest(value, items, n)
            chats += len(items)
            people += saved
            stamps += st
            scan.update(seen=chats, saved=people)
            last_page = value.get("_") != "messages.dialogsSlice" or not value["dialogs"]
            if last_page and len(items) == len(all_items):
                final = True
                break
            if not unpinned and anchor is None and len(items) == len(all_items) and chats < BATCH:
                nxt = {"date": 0, "id": 0, "peer": None}  # first page held only pinned chats
            else:
                nxt = next_anchor(unpinned, anchor)
            if nxt is None or nxt == anchor:
                raise RuntimeError(f"بعد از چت شماره {(n - 1) * BATCH + chats} نتوانستم ادامه را پیدا کنم")
            anchor = nxt
            if chats >= BATCH:
                end_anchor = anchor
                break
            await asyncio.sleep(0.4)
        set_batch(n, status="done", chats=chats, people=people, newest=max(stamps) if stamps else None,
                  oldest=min(stamps) if stamps else None, end_anchor=None if final else json.dumps(end_anchor),
                  final=int(final), scanned_at=int(time.time()), note="")
        if final:
            kv_set("total_chats", (n - 1) * BATCH + chats)
        scan["state"] = "done"
        return True
    except Exception as exc:
        set_batch(n, status="error", note=rpc_msg(exc))
        scan.update(state="error", note=rpc_msg(exc))
        return False


async def batch_worker(n, chain):
    while True:
        ok = await run_batch(n)
        final = db.execute("SELECT final FROM batches WHERE n=?", (n,)).fetchone()["final"]
        if not ok or not chain or scan["stop"] or final:
            return
        n += 1
        await asyncio.sleep(0.5)


async def fetch_total():
    value = await client.raw_page(None)
    total = value.get("count")
    if isinstance(total, int) and total > 0:
        kv_set("total_chats", total)
        return total
    return None


def batch_rows(total):
    saved = {r["n"]: dict(r) for r in db.execute("SELECT * FROM batches")}
    count = max([(total + BATCH - 1) // BATCH if total else 0] + list(saved))
    rows = []
    for n in range(1, count + 1):
        r = saved.get(n, {})
        prev = saved.get(n - 1)
        startable = n == 1 or bool(prev and prev["status"] == "done" and prev["end_anchor"] and not prev["final"])
        rows.append({"n": n, "from": (n - 1) * BATCH + 1, "to": min(n * BATCH, total) if total else n * BATCH,
                     "status": r.get("status", "pending"), "chats": r.get("chats", 0), "people": r.get("people", 0),
                     "newest": r.get("newest"), "oldest": r.get("oldest"), "note": r.get("note", ""),
                     "final": bool(r.get("final")), "startable": startable})
    return rows


@app.get("/api/batches", dependencies=[Depends(auth)])
async def batches():
    total = kv_get("total_chats")
    if total is None and client and client.is_authorized and scan["state"] != "running":
        try:
            total = await fetch_total()
        except Exception:
            total = None
    return {"total": total, "batch_size": BATCH, "rows": batch_rows(total)}


@app.post("/api/batches/{n}/scan", dependencies=[Depends(auth)])
async def batch_scan(n: int, chain: bool = False):
    global scan_task
    need_login()
    if scan["state"] == "running":
        raise HTTPException(409, "یک دسته در حال اسکن است")
    row = next((r for r in batch_rows(kv_get("total_chats")) if r["n"] == n), None)
    if row is None:
        raise HTTPException(404, "چنین دسته‌ای وجود ندارد")
    if not row["startable"]:
        raise HTTPException(409, f"ابتدا دسته {n - 1} را اسکن کنید (یا فایل آن را وارد کنید)")
    scan["stop"] = False
    scan["state"] = "running"
    scan_task = asyncio.create_task(batch_worker(n, chain))
    return {"ok": True}


@app.post("/api/scan/stop", dependencies=[Depends(auth)])
async def scan_stop():
    scan["stop"] = True
    return {"ok": True}


@app.get("/api/batches/{n}/download", dependencies=[Depends(auth)])
async def batch_download(n: int):
    b = db.execute("SELECT * FROM batches WHERE n=?", (n,)).fetchone()
    if not b or b["status"] != "done":
        raise HTTPException(404, "این دسته هنوز تمام نشده")
    prev = db.execute("SELECT end_anchor FROM batches WHERE n=?", (n - 1,)).fetchone() if n > 1 else None
    rows = db.execute(f"SELECT {','.join(BACKUP_COLS)} FROM contacts WHERE batch=? ORDER BY last_date DESC, id", (n,)).fetchall()
    doc = {"format": "eitaa-dm-batch", "batch": n, "batch_size": BATCH, "total_chats": kv_get("total_chats"),
           "chats": b["chats"], "final": bool(b["final"]), "newest": b["newest"], "oldest": b["oldest"],
           "start_anchor": json.loads(prev["end_anchor"]) if prev and prev["end_anchor"] else None,
           "end_anchor": json.loads(b["end_anchor"]) if b["end_anchor"] else None,
           "contacts": [dict(r) for r in rows]}
    return StreamingResponse(iter([json.dumps(doc, ensure_ascii=False).encode("utf-8")]), media_type="application/json",
                             headers={"Content-Disposition": f'attachment; filename="eitaa-batch-{n:03d}.json"'})


# ---------------------------------------------------------------- diagnose
def page_summary(value):
    dates = {}
    for m in value.get("messages", []):
        if m.get("_") in ("message", "messageService"):
            try:
                dates[(peer_key(m["peer_id"]), m["id"])] = m.get("date", 0)
            except Exception:
                pass
    stamps, kinds = [], {}
    for item in value["dialogs"]:
        if item.get("_") != "dialog":
            kinds[item.get("_")] = kinds.get(item.get("_"), 0) + 1
            continue
        try:
            key = peer_key(item["peer"])
        except Exception:
            continue
        kinds[key[0].value] = kinds.get(key[0].value, 0) + 1
        d = dates.get((key, item.get("top_message")))
        if d:
            stamps.append(d)
    fmt = lambda t: time.strftime("%Y-%m-%d %H:%M", time.localtime(t))
    return {"reply": value.get("_"), "count_field": value.get("count"), "dialogs": len(value["dialogs"]),
            "kinds": kinds, "newest": fmt(max(stamps)) if stamps else None, "oldest": fmt(min(stamps)) if stamps else None}


@app.get("/api/diagnose", dependencies=[Depends(auth)])
async def diagnose():
    need_login()
    if scan["state"] == "running":
        raise HTTPException(409, "ابتدا اسکن را متوقف کنید")
    out = {"saved_people": db.execute("SELECT COUNT(*) FROM contacts").fetchone()[0],
           "saved_by_year": {r[0]: r[1] for r in db.execute(
               "SELECT strftime('%Y', last_date, 'unixepoch') y, COUNT(*) FROM contacts WHERE last_date>0 GROUP BY y")}}

    async def probe(name, anchor, folder=None):
        try:
            out[name] = page_summary(await client.raw_page(anchor, folder))
        except Exception as exc:
            out[name] = f"error: {type(exc).__name__}: {rpc_msg(exc)}"

    await probe("main_first_page", None)
    await probe("archive_first_page", None, 1)
    for rank in (0, 1, 10, 100):
        row = db.execute("SELECT id, access_hash, name FROM contacts WHERE last_date>0 ORDER BY last_date ASC "
                         "LIMIT 1 OFFSET ?", (rank,)).fetchone()
        if row is None:
            break
        try:
            await probe(f"after_oldest_saved_plus_{rank}", await anchor_for(row))
        except Exception as exc:
            out[f"after_oldest_saved_plus_{rank}"] = f"could not build anchor: {type(exc).__name__}: {exc}"
    return out


# ---------------------------------------------------------------- contacts list
def kw_key(term):
    """One key for a word however it is typed: case folded, Arabic yeh/kaf written as the Persian letters."""
    return term.strip().casefold().replace("\u064a", "\u06cc").replace("\u0643", "\u06a9")


def contact_query(q="", only_phone=False, skip_messaged=False, sort="last_date", order="desc", date_from=0, date_to=0,
                  kw=""):
    where, args = ["1=1"], []
    if kw.strip():  # only people whose chats contain this word (found earlier by the word search)
        where.append("id IN (SELECT contact_id FROM keyword_hits WHERE term=?)")
        args.append(kw_key(kw))
    if q.strip():
        like = f"%{q.strip()}%"
        where.append("(name LIKE ? OR username LIKE ? OR phone LIKE ?)")
        args += [like, like, like]
    if only_phone:
        where.append("phone IS NOT NULL AND phone!=''")
    if skip_messaged:
        where.append("id NOT IN (SELECT contact_id FROM sends WHERE status='sent')")
    if date_from > 0 or date_to > 0:  # date of the person's last message; people with no known date never match
        where.append("last_date>0")
        if date_from > 0:
            where.append("last_date>=?")
            args.append(date_from)
        if date_to > 0:
            where.append("last_date<=?")
            args.append(date_to)
    col = sort if sort in ("last_date", "name", "unread", "id") else "last_date"
    direction = "ASC" if order == "asc" else "DESC"
    return " AND ".join(where), args, f"{col} {direction}, id {direction}"


@app.get("/api/contacts", dependencies=[Depends(auth)])
async def contacts(q: str = "", only_phone: bool = False, skip_messaged: bool = False,
                   sort: str = "last_date", order: str = "desc", page: int = 1, size: int = 50,
                   date_from: int = 0, date_to: int = 0, kw: str = ""):
    where, args, order_by = contact_query(q, only_phone, skip_messaged, sort, order, date_from, date_to, kw)
    total = db.execute(f"SELECT COUNT(*) FROM contacts WHERE {where}", args).fetchone()[0]
    size = max(10, min(size, 200))
    rows = db.execute(
        f"""SELECT id,name,username,phone,last_date,unread,
            (SELECT COUNT(*) FROM sends s WHERE s.contact_id=contacts.id AND s.status='sent') AS sent_count
            FROM contacts WHERE {where} ORDER BY {order_by} LIMIT ? OFFSET ?""",
        args + [size, (max(page, 1) - 1) * size]).fetchall()
    return {"total": total, "rows": [dict(r) for r in rows]}


def csv_response(header, rows, filename):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(header)
    w.writerows(rows)
    data = "\ufeff" + buf.getvalue()  # BOM so Excel reads Persian text correctly
    return StreamingResponse(iter([data.encode("utf-8")]), media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@app.get("/api/export.csv", dependencies=[Depends(auth)])
async def export_contacts(q: str = "", only_phone: bool = False, skip_messaged: bool = False,
                          sort: str = "last_date", order: str = "desc", unique_phone: bool = True,
                          date_from: int = 0, date_to: int = 0, kw: str = ""):
    where, args, order_by = contact_query(q, only_phone, skip_messaged, sort, order, date_from, date_to, kw)
    rows = db.execute(f"SELECT id,name,username,phone,last_date FROM contacts WHERE {where} ORDER BY {order_by}",
                      args).fetchall()
    out, seen = [], set()
    for r in rows:
        if unique_phone and r["phone"]:
            if r["phone"] in seen:
                continue
            seen.add(r["phone"])
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(r["last_date"])) if r["last_date"] else ""
        out.append([r["name"], r["username"] or "", r["phone"] or "", when, r["id"]])
    return csv_response(["name", "username", "phone", "last_message", "eitaa_id"], out, "contacts.csv")


@app.post("/api/contacts/delete_all", dependencies=[Depends(auth)])
async def delete_all_contacts():
    """Wipe every saved person and the batch progress. Campaign reports keep the names they were sent with."""
    if scan["state"] == "running":
        raise HTTPException(409, "ابتدا اسکن در حال اجرا را متوقف کنید")
    waiting = db.execute("SELECT COUNT(*) FROM sends s JOIN campaigns c ON c.id=s.campaign_id "
                         "WHERE s.status='pending' AND c.status IN ('running','paused')").fetchone()[0]
    if active_campaign() or waiting:
        raise HTTPException(409, "یک کمپین در حال اجرا یا متوقف‌شده است؛ ابتدا آن را تمام یا «توقف» کنید")
    n = db.execute("SELECT COUNT(*) FROM contacts").fetchone()[0]
    db.execute("DELETE FROM contacts")
    db.execute("DELETE FROM keyword_hits")
    db.execute("DELETE FROM keyword_done")
    db.execute("DELETE FROM batches")
    db.execute("DELETE FROM kv WHERE key='total_chats'")
    db.commit()
    return {"deleted": n}


# ---------------------------------------------------------------- word search in messages
kw = {"state": "idle", "term": "", "method": "", "api": "", "pages": 0, "messages": 0, "found": 0, "unknown": 0,
      "done": 0, "total": 0, "rate": 0.0, "note": "", "stop": False}
kw_task = None
MAX_SEARCH_PAGES = 3000


def kw_variants(term):
    """The word as typed, with Persian letters and with Arabic ones (ی/ي ک/ك), since both are common in chats."""
    t = term.strip()
    persian = t.replace("\u064a", "\u06cc").replace("\u0643", "\u06a9")
    arabic = t.replace("\u06cc", "\u064a").replace("\u06a9", "\u0643")
    return list(dict.fromkeys([t, persian, arabic]))


def keyword_terms():
    names = kv_get("kw_terms", {})
    counts = {r[0]: r[1] for r in db.execute("SELECT term, COUNT(*) FROM keyword_hits GROUP BY term")}
    checked = {r[0]: r[1] for r in db.execute("SELECT term, COUNT(*) FROM keyword_done GROUP BY term")}
    return [{"key": k, "term": names.get(k, k), "hits": counts.get(k, 0), "checked": checked.get(k, 0)}
            for k in sorted(set(counts) | set(checked))]


def kw_count(key):
    return db.execute("SELECT COUNT(*) FROM keyword_hits WHERE term=?", (key,)).fetchone()[0]


async def kw_run_global(term):
    """Ask Eitaa to search every message for the word, page by page, and note which private chats came up."""
    key = kw_key(term)
    known = {r[0] for r in db.execute("SELECT id FROM contacts")}
    seen, reported = set(), 0
    use_ext = True      # Eitaa's own search first; the standard one if Eitaa refuses it on the very first request
    kw["api"] = "ext"
    try:
        for variant in kw_variants(term):
            rate, peer, mid = 0, None, 0
            while not kw["stop"] and kw["pages"] < MAX_SEARCH_PAGES:
                try:
                    value = await client.raw_search_global(variant, rate, peer, mid, ext=use_ext)
                except AccountRPCError as exc:
                    if exc.retry_after:
                        kw["note"] = f"ایتا خواست {exc.retry_after} ثانیه صبر کنیم، در حال انتظار..."
                        await asyncio.sleep(exc.retry_after + 1)
                        kw["note"] = ""
                        continue
                    if use_ext and kw["pages"] == 0:
                        use_ext, kw["api"] = False, "standard"
                        continue
                    raise
                msgs = [m for m in value["messages"] if m.get("_") == "message"]
                kw["pages"] += 1
                kw["messages"] += len(msgs)
                reported = max(reported, int(value.get("count") or 0))
                fresh = []
                for m in msgs:
                    try:
                        k = peer_key(m["peer_id"])
                    except Exception:
                        continue
                    if k[0] == PeerKind.USER and k[1] not in seen:
                        seen.add(k[1])
                        if k[1] in known:
                            fresh.append(k[1])
                if fresh:
                    db.executemany("INSERT OR IGNORE INTO keyword_hits(term, contact_id) VALUES(?,?)", [(key, i) for i in fresh])
                    db.commit()
                kw["found"] = kw_count(key)
                kw["unknown"] = len(seen - known)
                if not msgs or value.get("_") != "messages.messagesSlice":
                    break
                last = msgs[-1]
                rate = value.get("next_rate") or last.get("date", 0)
                mid = last["id"]
                try:
                    p = client._peers.get(peer_key(last["peer_id"]))
                    peer = p.to_input_peer() if p else None
                except Exception:
                    peer = None
                await asyncio.sleep(0.3)
        if kw["stop"]:
            kw["state"], kw["note"] = "stopped", "جستجو متوقف شد. نتیجه‌های تا اینجا ذخیره شده‌اند."
        elif kw["messages"] == 0:
            kw["state"], kw["note"] = "done", ("ایتا هیچ پیامی برای این کلمه برنگرداند. اگر مطمئنید کلمه وجود دارد، "
                                                "«جستجوی دقیق» را امتحان کنید (کندتر است ولی کامل‌تر).")
        else:
            kw["state"] = "done"
            kw["note"] = ""
            if kw["pages"] >= MAX_SEARCH_PAGES:
                kw["note"] = "به سقف تعداد صفحه‌ها رسیدیم؛ برای اطمینان «جستجوی دقیق» را بزنید."
            elif reported and kw["messages"] < reported:
                kw["note"] = (f"ایتا {reported} پیام اعلام کرد ولی فقط {kw['messages']} تا خوانده شد؛ "
                              "برای اطمینان «جستجوی دقیق» را بزنید.")
            if kw["unknown"]:
                kw["note"] = (kw["note"] + " " if kw["note"] else "") + \
                    f"{kw['unknown']} نفر هم پیدا شد که هنوز اسکن نشده‌اند (در لیست نیستند)."
    except Exception as exc:
        kw["state"], kw["note"] = "error", f"جستجو با خطا متوقف شد: {rpc_msg(exc)}"
        if getattr(exc, "rpc_type", "") == "INVALID_CONSTRUCTOR":
            kw["note"] = ("ایتا جستجوی سراسری پیام‌ها را برای این برنامه قبول نکرد (INVALID_CONSTRUCTOR). "
                          "«جستجوی دقیق (آهسته)» را امتحان کنید.")


async def kw_run_chat(term, ids):
    """Exact but slow: ask each chat on its own whether it contains the word. Chats already checked are skipped."""
    key = kw_key(term)
    done_ids = {r[0] for r in db.execute("SELECT contact_id FROM keyword_done WHERE term=?", (key,))}
    todo = [i for i in ids if i not in done_ids]
    kw["total"], kw["done"] = len(ids), len(ids) - len(todo)
    kw["found"] = kw_count(key)
    started, errors_in_row, since_commit = time.time(), 0, 0
    try:
        for cid in todo:
            if kw["stop"]:
                break
            row = db.execute("SELECT id, access_hash FROM contacts WHERE id=?", (cid,)).fetchone()
            if row is None:
                continue
            peer = {"_": "inputPeerUser", "user_id": row["id"], "access_hash": row["access_hash"]}
            while True:
                try:
                    value = await client.raw_search_peer(peer, term)
                    errors_in_row = 0
                    hit = (value.get("count") or 0) > 0 or any(m.get("_") == "message" for m in value["messages"])
                    break
                except AccountRPCError as exc:
                    if exc.retry_after:
                        kw["note"] = f"ایتا خواست {exc.retry_after} ثانیه صبر کنیم، در حال انتظار..."
                        await asyncio.sleep(exc.retry_after + 1)
                        kw["note"] = ""
                        if kw["stop"]:
                            hit = None
                            break
                        continue
                    errors_in_row += 1       # e.g. a deleted account: skip this chat
                    if errors_in_row >= 25:
                        raise
                    hit = False
                    break
            if hit is None:
                break
            if hit:
                db.execute("INSERT OR IGNORE INTO keyword_hits(term, contact_id) VALUES(?,?)", (key, cid))
            db.execute("INSERT OR IGNORE INTO keyword_done(term, contact_id) VALUES(?,?)", (key, cid))
            kw["done"] += 1
            since_commit += 1
            if since_commit >= 25:
                db.commit()
                since_commit = 0
                kw["found"] = kw_count(key)
                elapsed = max(time.time() - started, 1)
                kw["rate"] = round((kw["done"] - (len(ids) - len(todo))) / elapsed, 2)
            await asyncio.sleep(0.12)
        db.commit()
        kw["found"] = kw_count(key)
        if kw["stop"]:
            kw["state"], kw["note"] = "stopped", "جستجو متوقف شد. دفعه‌ی بعد از همین‌جا ادامه می‌دهد."
        else:
            kw["state"], kw["note"] = "done", ""
    except Exception as exc:
        db.commit()
        kw["state"], kw["note"] = "error", f"جستجو با خطا متوقف شد: {rpc_msg(exc)}"
        if getattr(exc, "rpc_type", "") == "INVALID_CONSTRUCTOR":
            kw["note"] = "ایتا جستجوی پیام‌ها را برای این برنامه قبول نکرد (INVALID_CONSTRUCTOR)."


class KwStart(BaseModel):
    term: str
    method: str = "global"      # global = fast, asks Eitaa to search everything | chat = slow, asks every chat
    fresh: bool = False         # forget earlier results for this word first
    in_list: bool = False       # chat method: only the people in the current list
    q: str = ""
    only_phone: bool = False
    skip_messaged: bool = False
    date_from: int = 0
    date_to: int = 0
    kw: str = ""


@app.post("/api/keyword/start", dependencies=[Depends(auth)])
async def keyword_start(body: KwStart):
    global kw_task
    need_login()
    term = body.term.strip()
    if len(term) < 2:
        raise HTTPException(400, "کلمه را بنویسید (حداقل ۲ حرف)")
    if kw["state"] == "running":
        raise HTTPException(409, "یک جستجو در حال اجراست")
    if scan["state"] == "running":
        raise HTTPException(409, "ابتدا صبر کنید اسکن چت‌ها تمام شود یا آن را متوقف کنید")
    if body.method not in ("global", "chat"):
        raise HTTPException(400, "روش جستجو نامعتبر است")
    if db.execute("SELECT COUNT(*) FROM contacts").fetchone()[0] == 0:
        raise HTTPException(400, "ابتدا چت‌ها را اسکن کنید")
    key = kw_key(term)
    names = kv_get("kw_terms", {})
    names[key] = term
    kv_set("kw_terms", names)
    if body.fresh:
        db.execute("DELETE FROM keyword_hits WHERE term=?", (key,))
        db.execute("DELETE FROM keyword_done WHERE term=?", (key,))
        db.commit()
    kw.update(state="running", term=term, method=body.method, api="", pages=0, messages=0, found=kw_count(key), unknown=0,
              done=0, total=0, rate=0.0, note="", stop=False)
    if body.method == "chat":
        if body.in_list:
            where, args, order_by = contact_query(body.q, body.only_phone, body.skip_messaged, "id", "asc",
                                                  body.date_from, body.date_to, body.kw)
            ids = [r[0] for r in db.execute(f"SELECT id FROM contacts WHERE {where} ORDER BY {order_by}", args)]
        else:
            ids = [r[0] for r in db.execute("SELECT id FROM contacts ORDER BY id")]
        kw_task = asyncio.create_task(kw_run_chat(term, ids))
    else:
        kw_task = asyncio.create_task(kw_run_global(term))
    return {"ok": True}


@app.post("/api/keyword/stop", dependencies=[Depends(auth)])
async def keyword_stop():
    kw["stop"] = True
    return {"ok": True}


class KwClear(BaseModel):
    term: str


@app.post("/api/keyword/clear", dependencies=[Depends(auth)])
async def keyword_clear(body: KwClear):
    if kw["state"] == "running":
        raise HTTPException(409, "یک جستجو در حال اجراست")
    key = kw_key(body.term)
    db.execute("DELETE FROM keyword_hits WHERE term=?", (key,))
    db.execute("DELETE FROM keyword_done WHERE term=?", (key,))
    db.commit()
    return {"ok": True}


# ---------------------------------------------------------------- backup / restore
BACKUP_COLS = ["id", "access_hash", "name", "username", "phone", "last_date", "unread", "is_contact"]


@app.get("/api/backup.csv", dependencies=[Depends(auth)])
async def backup():
    """Every saved person with the hidden ids needed to message them again (use Export CSV for Excel)."""
    rows = db.execute(f"SELECT {','.join(BACKUP_COLS)} FROM contacts ORDER BY id").fetchall()
    return csv_response(BACKUP_COLS, [list(r) for r in rows], "eitaa-backup.csv")


class ImportIn(BaseModel):
    csv: str


@app.post("/api/import", dependencies=[Depends(auth)])
async def import_backup(body: ImportIn):
    text = body.csv.lstrip("\ufeff").lstrip()
    if text.startswith("{"):  # a batch file made by this dashboard
        try:
            doc = json.loads(text)
            assert doc.get("format") == "eitaa-dm-batch"
            n = int(doc["batch"])
            size = int(doc.get("batch_size", BATCH))
        except Exception:
            raise HTTPException(400, "این فایل، فایل دسته‌ای ساخته‌شده توسط این داشبورد نیست")
        if size != BATCH:
            raise HTTPException(400, f"این فایل با دسته‌های {size}تایی ساخته شده؛ این سرور {BATCH}تایی کار می‌کند")
        rows = [(int(c["id"]), int(c["access_hash"]), c.get("name") or "", c.get("username") or None,
                 c.get("phone") or None, int(c.get("last_date") or 0), int(c.get("unread") or 0),
                 int(c.get("is_contact") or 0), n) for c in doc.get("contacts", [])]
        upsert_contacts(rows)
        db.execute("""INSERT INTO batches(n,status,chats,people,newest,oldest,end_anchor,final,scanned_at)
            VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(n) DO UPDATE SET status=excluded.status, chats=excluded.chats,
            people=excluded.people, newest=excluded.newest, oldest=excluded.oldest, end_anchor=excluded.end_anchor,
            final=excluded.final, scanned_at=excluded.scanned_at, note=''""",
                   (n, "done", doc.get("chats", 0), len(rows), doc.get("newest"), doc.get("oldest"),
                    json.dumps(doc["end_anchor"]) if doc.get("end_anchor") else None, int(bool(doc.get("final"))),
                    int(time.time())))
        db.commit()
        if doc.get("total_chats") and kv_get("total_chats") is None:
            kv_set("total_chats", doc["total_chats"])
        return {"imported": len(rows), "skipped": 0, "batch": n}
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames or not {"id", "access_hash"} <= set(reader.fieldnames):
        raise HTTPException(400, "این فایل پشتیبان نیست. از دکمه «پشتیبان» همین داشبورد استفاده کنید.")
    rows, bad = [], 0
    for r in reader:
        try:
            rows.append((int(r["id"]), int(r["access_hash"]), r.get("name") or "", r.get("username") or None,
                         r.get("phone") or None, int(r.get("last_date") or 0), int(r.get("unread") or 0),
                         int(r.get("is_contact") or 0), None))
        except (ValueError, TypeError):
            bad += 1
    upsert_contacts(rows)
    return {"imported": len(rows), "skipped": bad}


# ---------------------------------------------------------------- media
READY_WAIT = 4      # seconds to wait for a freshly uploaded file to become copyable
READY_TRIES = 8
MEDIA_KINDS = {"photo", "video", "voice", "audio", "file"}
AUDIO_MIME = {".m4a": "audio/mp4", ".mp3": "audio/mpeg", ".aac": "audio/aac", ".wav": "audio/wav", ".flac": "audio/flac",
              ".ogg": "audio/ogg", ".oga": "audio/ogg", ".opus": "audio/ogg", ".amr": "audio/amr", ".wma": "audio/x-ms-wma"}
MAX_UPLOAD = 2 * 1024**3


def is_ogg_opus(path: Path) -> bool:
    with open(path, "rb") as f:
        head = f.read(512)
    return head.startswith(b"OggS") and b"OpusHead" in head


async def prepare_voice(path: Path):
    """Voice messages must be Ogg/Opus. Convert with ffmpeg when there is one, else send as an audio file."""
    if is_ogg_opus(path):
        return path, "voice", ""
    ffmpeg = shutil.which("ffmpeg")
    if ffmpeg:
        out = path.with_name(path.stem + "-voice.ogg")
        proc = await asyncio.create_subprocess_exec(
            ffmpeg, "-y", "-i", str(path), "-vn", "-c:a", "libopus", "-b:a", "32k", "-ar", "48000", "-ac", "1", str(out),
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        if await proc.wait() == 0 and out.exists() and is_ogg_opus(out):
            return out, "voice", "به پیام صوتی تبدیل شد."
    return path, "audio", ("نتوانستم این فایل را به پیام صوتی تبدیل کنم (به ffmpeg یا فایل .ogg/.opus نیاز دارد)، "
                           "پس به صورت فایل صوتی ارسال می‌شود.")


@app.post("/api/media", dependencies=[Depends(auth)])
async def upload_media(request: Request, name: str, kind: str, duration: int = 0, width: int = 0, height: int = 0):
    """Raw file bytes in the body. Stored on the server; sent to Eitaa once, when the campaign starts."""
    if kind not in MEDIA_KINDS:
        raise HTTPException(400, "نوع فایل نامعتبر است")
    if kind in ("video", "voice") and duration <= 0:
        raise HTTPException(400, "طول این فایل خوانده نشد. ویدیوی mp4/webm یا فایل صوتی ogg/mp3 امتحان کنید")
    if kind == "video" and (width <= 0 or height <= 0):
        raise HTTPException(400, "ابعاد این ویدیو خوانده نشد. فایل mp4 یا webm امتحان کنید")
    MEDIA_DIR.mkdir(parents=True, exist_ok=True)
    mid = secrets.token_hex(8)
    suffix = Path(name).suffix
    path = MEDIA_DIR / (mid + (suffix if re.fullmatch(r"\.[A-Za-z0-9]{1,10}", suffix) else ""))
    size = 0
    try:
        with open(path, "wb") as f:
            async for chunk in request.stream():
                size += len(chunk)
                if size > MAX_UPLOAD:
                    raise HTTPException(413, "حجم فایل بیشتر از ۲ گیگابایت است")
                f.write(chunk)
        if size == 0:
            raise HTTPException(400, "فایل خالی است")
        note = ""
        if kind == "voice":
            path, kind, note = await prepare_voice(path)
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    meta = {"id": mid, "file": path.name, "name": name, "kind": kind, "size": size, "duration": duration,
            "width": width, "height": height, "note": note}
    kv_set(f"media:{mid}", meta)
    return meta


async def upload_to_saved(media, caption):
    """Send the file to the account's own Saved Messages once; returns that message's id."""
    path = str(MEDIA_DIR / media["file"])
    kind = media["kind"]
    if kind == "photo":
        msg = await client.send_photo("me", path, caption)
    elif kind == "video":
        msg = await client.send_video("me", path, caption, duration=media["duration"], width=media["width"],
                                      height=media["height"])
    elif kind == "voice":
        msg = await client.send_voice("me", path, caption, duration=media["duration"])
    elif kind == "audio":  # the library cannot send "audio"; an audio file goes as a document with the right type
        ext = Path(path).suffix.lower()
        msg = await client.send_file("me", path, caption, kind=MediaKind.DOCUMENT, filename=media["name"],
                                     mime_type=AUDIO_MIME.get(ext) or mimetypes.guess_type(path)[0] or "audio/mpeg")
    else:
        msg = await client.send_file("me", path, caption, kind=MediaKind.DOCUMENT)
    return getattr(msg, "id", None) or msg["id"]



@app.get("/api/saved/last", dependencies=[Depends(auth)])
async def saved_last():
    """Return the newest message in the account's Saved Messages (for forward/copy campaigns)."""
    need_login()
    try:
        page = await client.get_history_page("me", limit=1)
    except Exception as exc:
        raise HTTPException(502, f"خواندن پیام‌های ذخیره‌شده ناموفق بود: {exc}") from exc
    if not page.messages:
        raise HTTPException(404, "پیام‌های ذخیره‌شده خالی است")
    msg = page.messages[0]
    media = None
    if msg.media is not None:
        m = msg.media
        media = {
            "kind": getattr(m, "kind", None).value if getattr(m, "kind", None) else None,
            "mime_type": getattr(m, "mime_type", None),
            "file_name": getattr(m, "file_name", None),
            "size": getattr(m, "size", None),
            "duration": getattr(m, "duration", None),
            "width": getattr(m, "width", None),
            "height": getattr(m, "height", None),
        }
    return {
        "id": msg.id,
        "date": msg.date,
        "text": msg.text or "",
        "has_media": bool(msg.has_media),
        "is_service": bool(msg.is_service),
        "outgoing": bool(msg.outgoing),
        "media": media,
    }


# ---------------------------------------------------------------- campaigns
class CampaignIn(BaseModel):
    text: str
    mode: str  # ids | first | last | random | all | range
    ids: list[int] = []
    n: int = 0
    q: str = ""
    only_phone: bool = False
    skip_messaged: bool = False
    sort: str = "last_date"
    order: str = "desc"
    delay_min: float = 6
    delay_max: float = 14
    media_id: Optional[str] = None
    saved_id: Optional[int] = None  # existing message id in Saved Messages (skip upload)
    show_label: bool = False
    date_from: int = 0   # mode "range": first day, as seconds since 1970 (0 = no limit)
    date_to: int = 0     # mode "range": last day, end of that day (0 = no limit)
    kw: str = ""         # only people whose chats contain this word (after a word search)


def campaign_row(cid):
    c = db.execute("SELECT * FROM campaigns WHERE id=?", (cid,)).fetchone()
    if not c:
        return None
    counts = {r["status"]: r["n"] for r in db.execute(
        "SELECT status, COUNT(*) n FROM sends WHERE campaign_id=? GROUP BY status", (cid,))}
    total = sum(counts.values())
    return {**dict(c), "total": total, "pending": counts.get("pending", 0), "sent": counts.get("sent", 0),
            "failed": counts.get("failed", 0), "uncertain": counts.get("uncertain", 0)}


def set_status(cid, status, note=""):
    db.execute("UPDATE campaigns SET status=?, note=? WHERE id=?", (status, note, cid))
    db.commit()


async def nap(seconds):
    """Sleep, but wake early (returns True) if the campaign is stopped."""
    try:
        await asyncio.wait_for(stop_event.wait(), timeout=seconds)
        return True
    except asyncio.TimeoutError:
        return False


async def send_worker(cid):
    camp = db.execute("SELECT * FROM campaigns WHERE id=?", (cid,)).fetchone()
    media = json.loads(camp["media"]) if camp["media"] else None
    saved_id = camp["saved_id"]
    fails_in_row = 0
    not_ready = {}
    set_status(cid, "running")
    try:
        while True:
            await run_event.wait()
            if stop_event.is_set():
                set_status(cid, "stopped")
                return
            if media and not saved_id:  # upload once to Saved Messages; every person then gets a server-side copy
                set_status(cid, "running", "در حال آپلود یک‌باره فایل در پیام‌های ذخیره‌شده شما...")
                try:
                    saved_id = await upload_to_saved(media, camp["text"])
                except AccountRPCError as exc:
                    if exc.retry_after:
                        if await nap(exc.retry_after + 1):
                            set_status(cid, "stopped")
                            return
                        continue
                    set_status(cid, "paused", f"آپلود ناموفق بود ({fa_rpc(exc.rpc_type)}). برای تلاش دوباره «ادامه» را بزنید.")
                    run_event.clear()
                    continue
                except Exception as exc:
                    set_status(cid, "paused", f"آپلود ناموفق بود: {exc}. برای تلاش دوباره «ادامه» را بزنید.")
                    run_event.clear()
                    continue
                db.execute("UPDATE campaigns SET saved_id=? WHERE id=?", (saved_id, cid))
                db.commit()
                set_status(cid, "running", "آپلود شد. چند لحظه صبر می‌کنیم تا ایتا آن را در دسترس بگذارد...")
                if await nap(READY_WAIT):
                    set_status(cid, "stopped")
                    return
                set_status(cid, "running")
            row = db.execute(
                """SELECT s.seq, c.id, c.access_hash, c.name, c.username FROM sends s
                   JOIN contacts c ON c.id=s.contact_id
                   WHERE s.campaign_id=? AND s.status='pending' ORDER BY s.seq LIMIT 1""", (cid,)).fetchone()
            if row is None:
                set_status(cid, "done")
                return
            first = (row["name"] or "").split(" ")[0]
            text = re.sub(r"[ \t]{2,}", " ", camp["text"].replace("{name}", first)).strip() or camp["text"]
            peer = AccountPeer(row["id"], PeerKind.USER, row["access_hash"], row["name"] or "", row["username"])
            outcome, error = "sent", ""
            try:
                if saved_id and camp["show_label"]:
                    await client.forward_message(peer, "me", saved_id)
                elif saved_id:
                    await client.copy_message(peer, "me", saved_id)
                else:
                    await client.send_message(peer, text)
            except AccountRPCError as exc:
                if exc.retry_after:
                    set_status(cid, "running", f"ایتا خواست {exc.retry_after} ثانیه صبر کنیم")
                    if await nap(exc.retry_after + 1):
                        set_status(cid, "stopped")
                        return
                    set_status(cid, "running")
                    continue  # nothing was sent; retry the same person
                if exc.rpc_type in ("PEER_FLOOD", "USER_RESTRICTED", "USER_DEACTIVATED_BAN"):
                    set_status(cid, "paused", f"ایتا ارسال را متوقف کرد ({fa_rpc(exc.rpc_type)}). کمی صبر کنید، بعد «ادامه» را بزنید.")
                    run_event.clear()
                    continue
                outcome, error = "failed", fa_rpc(exc.rpc_type)
            except PeerResolveError as exc:
                if saved_id and not_ready.get(row["seq"], 0) < READY_TRIES:
                    not_ready[row["seq"]] = not_ready.get(row["seq"], 0) + 1
                    set_status(cid, "running", f"ایتا می‌گوید پیام منبع هنوز آماده نیست، تلاش دوباره "
                                               f"({not_ready[row['seq']]}/{READY_TRIES})...")
                    if await nap(READY_WAIT):
                        set_status(cid, "stopped")
                        return
                    continue  # the check happens before anything is sent, so retrying cannot duplicate
                outcome, error = "failed", f"پیام منبع پس از {not_ready.get(row['seq'], 0)} بار تلاش دوباره در دسترس نبود (PeerResolveError)"
            except SendMessageUncertainError:
                outcome, error = "uncertain", "معلوم نیست رسیده یا نه؛ برای جلوگیری از ارسال تکراری دوباره تلاش نشد"
            except SessionRevokedError:
                set_status(cid, "paused", "ایتا این حساب را خارج کرد. دوباره وارد شوید، بعد «ادامه» را بزنید.")
                run_event.clear()
                continue
            except Exception as exc:
                outcome, error = "failed", f"{type(exc).__name__}: {exc}"[:200]
            db.execute("UPDATE sends SET status=?, error=?, ts=? WHERE seq=?",
                       (outcome, error, int(time.time()), row["seq"]))
            db.commit()
            fails_in_row = fails_in_row + 1 if outcome == "failed" else 0
            if fails_in_row >= 8:
                fails_in_row = 0
                set_status(cid, "paused", "۸ خطای پشت‌سرهم. فهرست مشکلات را ببینید، بعد «ادامه» را بزنید.")
                run_event.clear()
                continue
            if await nap(random.uniform(camp["delay_min"], camp["delay_max"])):
                set_status(cid, "stopped")
                return
    except asyncio.CancelledError:
        set_status(cid, "paused", "سرور متوقف شد؛ «ادامه» را بزنید")
        raise
    except Exception as exc:
        set_status(cid, "paused", f"خطای داخلی: {exc}")


def active_campaign():
    t = sender["task"]
    return sender["campaign"] if t and not t.done() else None


def launch(cid):
    stop_event.clear()
    run_event.set()
    sender["campaign"] = cid
    sender["task"] = asyncio.create_task(send_worker(cid))


@app.post("/api/campaigns", dependencies=[Depends(auth)])
async def create_campaign(body: CampaignIn):
    need_login()
    if active_campaign():
        raise HTTPException(409, "یک کمپین در حال اجراست. ابتدا آن را متوقف کنید.")
    text = body.text.strip()
    media = kv_get(f"media:{body.media_id}") if body.media_id else None
    if body.media_id and not media:
        raise HTTPException(400, "فایل را دوباره آپلود کنید؛ دیگر روی سرور نیست")
    saved_id = body.saved_id
    if saved_id is not None:
        if type(saved_id) is not int or not 0 < saved_id < 2**31:
            raise HTTPException(400, "شناسه پیام ذخیره‌شده نامعتبر است")
        if body.media_id:
            raise HTTPException(400, "هم‌زمان فایل جدید و پیام ذخیره‌شده را انتخاب نکنید")
    if not text and not media and not saved_id:
        raise HTTPException(400, "ابتدا پیام را بنویسید یا یک پیام ذخیره‌شده انتخاب کنید")
    if len(text.encode("utf-16-le")) // 2 > (1024 if (media or saved_id) else 4096):
        raise HTTPException(400, f"{'کپشن' if (media or saved_id) else 'پیام'} بیشتر از {1024 if (media or saved_id) else 4096} کاراکتر است")
    dmin, dmax = max(1.0, body.delay_min), max(body.delay_min, body.delay_max, 1.0)
    dfrom, dto = (max(body.date_from, 0), max(body.date_to, 0)) if body.mode == "range" else (0, 0)
    if body.mode == "range":
        if dfrom <= 0 and dto <= 0:
            raise HTTPException(400, "حداقل یکی از دو تاریخ را وارد کنید")
        if dfrom > 0 and dto > 0 and dfrom > dto:
            raise HTTPException(400, "تاریخ شروع بعد از تاریخ پایان است")
    where, args, order_by = contact_query(body.q, body.only_phone, body.skip_messaged, body.sort, body.order, dfrom, dto, body.kw)
    if body.mode == "ids":
        ids = list(dict.fromkeys(body.ids))
    elif body.mode in ("first", "last", "random", "all", "range"):
        rows = db.execute(f"SELECT id FROM contacts WHERE {where} ORDER BY {order_by}", args).fetchall()
        ids = [r["id"] for r in rows]
        if body.mode == "random":
            random.shuffle(ids)
        if body.mode in ("first", "random"):
            ids = ids[:max(body.n, 0)]
        elif body.mode == "last":   # the end of the list, in the order the list is shown
            ids = ids[-body.n:] if body.n > 0 else []
    else:
        raise HTTPException(400, "حالت انتخاب نامعتبر است")
    if not ids:
        raise HTTPException(400, "هیچ گیرنده‌ای انتخاب نشده")
    if saved_id:
        kind = "saved"
    elif media:
        kind = media["kind"]
    else:
        kind = "text"
    cur = db.execute("INSERT INTO campaigns(text,created,status,delay_min,delay_max,kind,media,show_label,saved_id) "
                     "VALUES(?,?,?,?,?,?,?,?,?)", (text, int(time.time()), "running", dmin, dmax,
                                                 kind,
                                                 json.dumps(media) if media else None, int(body.show_label),
                                                 saved_id))
    cid = cur.lastrowid
    db.executemany("INSERT OR IGNORE INTO sends(campaign_id,contact_id,name,username,phone) "
                   "SELECT ?,id,name,username,phone FROM contacts WHERE id=?", [(cid, i) for i in ids])
    db.commit()
    launch(cid)
    return {"id": cid, "recipients": len(ids)}


@app.get("/api/campaigns", dependencies=[Depends(auth)])
async def campaigns():
    ids = [r["id"] for r in db.execute("SELECT id FROM campaigns ORDER BY id DESC LIMIT 20")]
    return {"active": active_campaign(), "campaigns": [campaign_row(i) for i in ids]}


@app.post("/api/campaigns/{cid}/{action}", dependencies=[Depends(auth)])
async def campaign_action(cid: int, action: str):
    c = campaign_row(cid)
    if not c:
        raise HTTPException(404, "چنین کمپینی وجود ندارد")
    running = active_campaign() == cid
    if action == "pause" and running:
        run_event.clear()
        set_status(cid, "paused", "توسط شما متوقف شد")
    elif action == "resume":
        need_login()
        if running:
            run_event.set()
            set_status(cid, "running")
        elif active_campaign():
            raise HTTPException(409, "کمپین دیگری در حال اجراست")
        elif c["pending"] > 0:
            launch(cid)
        else:
            raise HTTPException(409, "چیزی برای ارسال نمانده")
    elif action == "stop":
        if running:
            stop_event.set()
            run_event.set()
        else:
            set_status(cid, "stopped")
    else:
        raise HTTPException(400, "عملیات نامعتبر")
    return {"ok": True}


@app.get("/api/campaigns/{cid}/sends", dependencies=[Depends(auth)])
async def campaign_sends(cid: int, status: str = "failed", limit: int = 200):
    rows = db.execute(
        """SELECT COALESCE(c.name, s.name) AS name, COALESCE(c.username, s.username) AS username,
           COALESCE(c.phone, s.phone) AS phone, s.status, s.error FROM sends s LEFT JOIN contacts c ON c.id=s.contact_id
           WHERE s.campaign_id=? AND s.status=? ORDER BY s.seq LIMIT ?""", (cid, status, min(limit, 1000))).fetchall()
    return [dict(r) for r in rows]


@app.get("/api/campaigns/{cid}/export.csv", dependencies=[Depends(auth)])
async def campaign_export(cid: int):
    rows = db.execute(
        """SELECT COALESCE(c.name, s.name) AS name, COALESCE(c.username, s.username) AS username,
           COALESCE(c.phone, s.phone) AS phone, s.status, s.error, s.ts FROM sends s
           LEFT JOIN contacts c ON c.id=s.contact_id WHERE s.campaign_id=? ORDER BY s.seq""", (cid,)).fetchall()
    out = [[r["name"], r["username"] or "", r["phone"] or "", r["status"], r["error"],
            time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts"])) if r["ts"] else ""] for r in rows]
    return csv_response(["name", "username", "phone", "status", "error", "time"], out, f"campaign-{cid}.csv")
