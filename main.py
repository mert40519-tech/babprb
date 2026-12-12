#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Ahbap Wallet — Escrow + Wallet Bot v6.2
pip install -U aiogram aiosqlite aiohttp tronpy eth-account web3

v6.1: Özel emoji sistemi
  • Emoji ID'leri admin panelinden (👑 Admin Panel → 😀 Emojiler) değiştirilir.
  • Admin Premium emoji gönderir, bot ID'yi otomatik okuyup kaydeder.
  • Mesajlardaki düz emojiler (💎 ⚡ 🔷 💼 ✅ ❌ ⚠️ ⏳ 🛡 💰) otomatik özel emojiye çevrilir.
  • Butonlardaki baştaki emoji, buton ikonuna (icon_custom_emoji_id) çevrilir.
  • Telegram reddederse otomatik olarak normal emojiye döner (bot bozulmaz).
"""

import asyncio
import html
import json
import logging
import os
import random
import re
import secrets
import shutil
import sqlite3
import tempfile
import time
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple

import aiohttp
import aiosqlite
from aiogram import BaseMiddleware, Bot, Dispatcher, F, Router
from aiogram.client.default import DefaultBotProperties
from aiogram.exceptions import TelegramBadRequest
from aiogram.filters import Command, CommandObject, StateFilter
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.fsm.storage.memory import MemoryStorage
from aiogram.methods import (
    EditMessageCaption,
    EditMessageReplyMarkup,
    EditMessageText,
    SendAnimation,
    SendDocument,
    SendMessage,
    SendPhoto,
    SendVideo,
)
from aiogram.types import (
    CallbackQuery,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Message,
)

# ═══════════════════════════════════════════════════════════
#  YAPILANDIRMA  (mevcut ayarlar aynen korundu)
# ═══════════════════════════════════════════════════════════
BOT_TOKEN     = os.getenv("BOT_TOKEN",      "9249507407:AAEda5ul09Na65mlQ7zZyiYc9_5zEcpUOfE")
ADMIN_IDS     = [int(x) for x in os.getenv("ADMIN_IDS", "9195108334").split(",") if x.strip()]
DB_PATH       = os.getenv("DB_PATH",        "escrow.db")
FEE_PERCENT   = float(os.getenv("FEE_PERCENT",    "4.0"))
PAYMENT_HOURS = int(os.getenv("PAYMENT_HOURS",    "0"))
MONITOR_SEC   = int(os.getenv("MONITOR_SEC",      "30"))
TRON_API_KEY  = os.getenv("TRON_API_KEY",   "")

ADMIN_APPROVE_HOURS = int(os.getenv("ADMIN_APPROVE_HOURS", "72"))

MASTER_TRX_ADDR = os.getenv("MASTER_TRX_ADDR", "TE8o7mf1Z92ELZzUS6dY57t4SvcCBCZbyB")
MASTER_TRX_KEY  = os.getenv("MASTER_TRX_KEY",  "2a7de4ef6d80a393d7b16384b90bcdb3df0eb1ef15ba1c827e78b992245a9e36")
MASTER_ETH_ADDR = os.getenv("MASTER_ETH_ADDR", "0xdc1949e9E6dBEDEd4Ccb03E92007B302638F6278")
MASTER_ETH_KEY  = os.getenv("MASTER_ETH_KEY",  "60a86f6f474b3f0743d4bfaa4591e9e55e8cb14f57a2d78ab42a93c8660dea39")
MASTER_BTC_ADDR = os.getenv("MASTER_BTC_ADDR", "")

# ── Yeni ayarlar (hepsi admin panelinden de değiştirilebilir) ──
BRAND             = "Mswap Ödeme Hizmeti"
GROUP_ID_ENV      = int(os.getenv("GROUP_ID", "0"))                 # /tic ve /tlist grubu (veya grupta /grupayarla)
COMMUNITY_LINK    = os.getenv("COMMUNITY_LINK", "cezievi")                 # Topluluk butonu linki
CONTACT_ADMIN     = os.getenv("CONTACT_ADMIN", "AhpabTRYDestek")       # "Adminle İletişime Geç" hedefi
MIN_COLLATERAL_USD = float(os.getenv("MIN_COLLATERAL_USD", "500"))
SWAP_FEE_PERCENT  = float(os.getenv("SWAP_FEE_PERCENT", "0"))        # anında çevirim komisyonu (%), varsayılan 0
SWAP_MIN_USDT     = float(os.getenv("SWAP_MIN_USDT", "1"))
TEMINAT_CHANNEL_ENV = int(os.getenv("TEMINAT_CHANNEL_ID", "-1005915380517"))     # teminat duyuru kanalı
BACKUP_GROUP_ENV  = int(os.getenv("BACKUP_GROUP_ID", "-1005821422500"))          # Railway'de DB silinse bile yedek grubunu bilmesi için
BACKUP_EVERY_SEC  = int(os.getenv("BACKUP_EVERY_SEC", "300"))       # 5 dk
# ═══════════════════════════════════════════════════════════

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s — %(message)s")
log = logging.getLogger("ahbap")

USDT_CONTRACT = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"

# BTC: güvenli adres üretimi olmadığı için kaldırıldı (sahte adrese yatan fon kaybolur).
COINS: Dict[str, str] = {
    "USDT_TRC20": "USDT (TRC20)",
    "USDT":       "USDT (TRC20)",
    "TRX":        "TRX",
    "ETH":        "ETH",
}
PICK_COINS = ("USDT_TRC20", "TRX", "ETH")

# Kendi custom_emoji_id değerlerinle doldur (admin panelinden de değiştirilebilir):
CUSTOM_EMOJI_IDS: Dict[str, str] = {
    "diamond": "5427168083074628963",   # 💎
    "bolt":    "5456140674028019486",   # ⚡
    "blue_di": "5312536423851630001",   # 🔷
    "wallet":  "5409048419211682843",   # 💼
    "check":   "5237699328843200968",   # ✅
    "cross":   "5210952531676504517",   # ❌
    "warn":    "5447644880824181073",   # ⚠️
    "clock":   "5386367538735104399",   # ⏳
    "shield":  "5251203410396458957",   # 🛡
    "money":   "5233326571099534068",   # 💰
}

FALLBACK_EMOJI: Dict[str, str] = {
    "diamond": "💎",
    "bolt":    "⚡",
    "blue_di": "🔷",
    "wallet":  "💼",
    "check":   "✅",
    "cross":   "❌",
    "warn":    "⚠️",
    "clock":   "⏳",
    "shield":  "🛡",
    "money":   "💰",
}

# ═══════════════════════════════════════════════════════════
#  ÖZEL EMOJİ SİSTEMİ
# ═══════════════════════════════════════════════════════════
EMOJI_KEYS = list(FALLBACK_EMOJI.keys())
EMOJI_LABELS = {
    "diamond": "USDT", "bolt": "TRX", "blue_di": "ETH", "wallet": "Cüzdan",
    "check": "Onay ✔", "cross": "Hata / İptal", "warn": "Uyarı", "clock": "Bekleme",
    "shield": "Teminat / Güvenlik", "money": "Para",
}
# Çalışma anında geçerli ID'ler (kod değerleri + admin panelinden kaydedilenler)
EMOJI_IDS: Dict[str, str] = dict(CUSTOM_EMOJI_IDS)
ICONS_ON: bool = True   # butonlarda icon_custom_emoji_id kullan

# Düz emoji → anahtar (⚠ varyasyon seçicisiz yazılır, regex \ufe0f'yi yutar)
PLAIN_TO_KEY: Dict[str, str] = {
    "💎": "diamond", "⚡": "bolt", "🔷": "blue_di", "💼": "wallet", "✅": "check",
    "❌": "cross", "⚠": "warn", "⏳": "clock", "🛡": "shield", "💰": "money",
}
EXTRA_EMOJIS: Dict[str, str] = {}   # admin panelinden eklenen: düz emoji → custom_emoji_id
_EMO_RE = None
_BTN_START_RE = None


def _rebuild_emoji_regex() -> None:
    global _EMO_RE, _BTN_START_RE
    keys = sorted(set(PLAIN_TO_KEY) | set(EXTRA_EMOJIS), key=len, reverse=True)
    alt = "|".join(re.escape(k) for k in keys)
    _EMO_RE = re.compile("(" + alt + r")\ufe0f?")
    _BTN_START_RE = re.compile("(" + alt + r")\ufe0f?\s*")


_rebuild_emoji_regex()
_TG_EMOJI_RE = re.compile(r"(<tg-emoji.*?</tg-emoji>)", re.S)


def em(key: str) -> str:
    """Özel emoji varsa <tg-emoji> HTML etiketi, yoksa normal emoji döndürür."""
    fb = FALLBACK_EMOJI.get(key, "✨")
    eid = (EMOJI_IDS.get(key) or "").strip()
    if eid:
        return f'<tg-emoji emoji-id="{eid}">{fb}</tg-emoji>'
    return fb


class _LazyEmoji:
    """COIN_EMOJI.get(...) çağrıları her seferinde güncel emoji ID'sini kullansın diye."""
    def __init__(self, mapping: Dict[str, str]):
        self._m = mapping

    def get(self, k, default: str = "") -> str:
        key = self._m.get(k)
        return em(key) if key else default


COIN_EMOJI = _LazyEmoji({
    "USDT_TRC20": "diamond",
    "USDT":       "diamond",
    "TRX":        "bolt",
    "ETH":        "blue_di",
    "BTC":        "money",
})
# Buton metinlerinde HTML kullanılamaz → düz emoji (middleware bunu ikona çevirir)
COIN_BTN = {"USDT_TRC20": "💎", "USDT": "💎", "TRX": "⚡", "ETH": "🔷", "BTC": "💰"}

STATUS_EMOJI = _LazyEmoji({
    "confirmed": "clock",
    "released":  "check",
    "cancelled": "cross",
    "disputed":  "warn",
})

PLUS_TYPES = {"deposit", "receive", "escrow_out", "withdraw_refund", "escrow_refund", "collateral_refund", "swap_in"}
TX_EMOJI = {
    "deposit": "📥", "withdraw": "📤", "withdraw_hold": "⏳", "withdraw_refund": "↩️",
    "send": "➡️", "receive": "⬅️", "escrow_in": "🤝", "escrow_out": "🤝",
    "escrow_fee": "💸", "escrow_refund": "↩️", "collateral": "🛡", "collateral_refund": "↩️",
    "sweep": "🔄", "swap_out": "⚡", "swap_in": "⚡",
}


def _emoji_for(plain: str) -> Tuple[str, str]:
    """(custom_emoji_id, yedek emoji) döndürür."""
    key = PLAIN_TO_KEY.get(plain)
    if key:
        return (EMOJI_IDS.get(key) or "").strip(), FALLBACK_EMOJI[key]
    return (EXTRA_EMOJIS.get(plain) or "").strip(), plain


def _emo_sub(m: "re.Match") -> str:
    eid, fb = _emoji_for(m.group(1))
    if not eid:
        return m.group(0)
    return f'<tg-emoji emoji-id="{eid}">{fb}</tg-emoji>'


def emojify_text(text: str) -> str:
    """Metindeki düz emojileri <tg-emoji> etiketine çevirir (mevcut etiketlere dokunmaz)."""
    parts = _TG_EMOJI_RE.split(text)
    for i in range(0, len(parts), 2):
        parts[i] = _EMO_RE.sub(_emo_sub, parts[i])
    return "".join(parts)


def emojify_markup(rm: InlineKeyboardMarkup) -> Optional[InlineKeyboardMarkup]:
    """Buton metninin başındaki emojiyi icon_custom_emoji_id'ye çevirir. Değişiklik yoksa None."""
    try:
        changed, rows = False, []
        for row in rm.inline_keyboard:
            new_row = []
            for b in row:
                m = _BTN_START_RE.match(b.text or "")
                eid = _emoji_for(m.group(1))[0] if m else ""
                rest = b.text[m.end():] if m else ""
                if m and eid and rest.strip():
                    data = b.model_dump(exclude_none=True)
                    data["text"] = rest
                    data["icon_custom_emoji_id"] = eid
                    new_row.append(InlineKeyboardButton(**data))
                    changed = True
                else:
                    new_row.append(b)
            rows.append(new_row)
        return InlineKeyboardMarkup(inline_keyboard=rows) if changed else None
    except Exception as e:
        log.warning("Buton ikonu dönüştürülemedi: %s", e)
        return None


_EMOJI_METHODS = (SendMessage, EditMessageText, SendAnimation, SendVideo, SendPhoto,
                  SendDocument, EditMessageCaption, EditMessageReplyMarkup)


def _transform_method(method):
    if not isinstance(method, _EMOJI_METHODS):
        return method
    upd = {}
    pm = getattr(method, "parse_mode", None)
    html_ok = not (isinstance(pm, str) and pm.upper() != "HTML")
    if html_ok:
        for field, ent in (("text", "entities"), ("caption", "caption_entities")):
            val = getattr(method, field, None)
            if isinstance(val, str) and val and not getattr(method, ent, None):
                new = emojify_text(val)
                if new != val:
                    upd[field] = new
    rm = getattr(method, "reply_markup", None)
    if ICONS_ON and isinstance(rm, InlineKeyboardMarkup):
        new_rm = emojify_markup(rm)
        if new_rm is not None:
            upd["reply_markup"] = new_rm
    return method.model_copy(update=upd) if upd else method


async def emoji_request_mw(make_request, bot, method):
    """Tüm giden isteklerde özel emojiyi uygular; Telegram reddederse düz emojiyle tekrar dener."""
    try:
        new = _transform_method(method)
    except Exception as e:
        log.warning("Emoji dönüşümü atlandı: %s", e)
        new = method
    if new is not method:
        try:
            return await make_request(bot, new)
        except TelegramBadRequest as e:
            if "not modified" in str(e).lower():
                raise
            log.warning("Özel emoji reddedildi, düz emojiyle tekrar deneniyor: %s", e)
    return await make_request(bot, method)


async def load_emojis() -> None:
    """Kod değerlerini + admin panelinden kaydedilen ID'leri belleğe yükler."""
    global ICONS_ON
    EMOJI_IDS.clear()
    EMOJI_IDS.update(CUSTOM_EMOJI_IDS)
    saved = await cfg_get("custom_emojis", {})
    if isinstance(saved, dict):
        EMOJI_IDS.update({k: str(v).strip() for k, v in saved.items()
                          if k in FALLBACK_EMOJI and str(v).strip()})
    ICONS_ON = bool(await cfg_get("btn_icons", True))
    EXTRA_EMOJIS.clear()
    extra = await cfg_get("extra_emojis", {})
    if isinstance(extra, dict):
        EXTRA_EMOJIS.update({str(k).replace("\ufe0f", ""): str(v).strip()
                             for k, v in extra.items() if str(v).strip()})
    _rebuild_emoji_regex()


def normalize_coin(c: str) -> str:
    c = c.upper()
    return "USDT_TRC20" if c == "USDT" else c

def coin_display(coin: str) -> str:
    c = normalize_coin(coin)
    return "USDT" if c == "USDT_TRC20" else c

def num(v: float) -> str:
    s = f"{v:.6f}".rstrip("0").rstrip(".")
    return s or "0"

esc = html.escape

# ═══════════════════════════════════════════════════════════
#  VERİTABANI
# ═══════════════════════════════════════════════════════════

async def db_init() -> None:
    async with aiosqlite.connect(DB_PATH) as db:
        await db.executescript("""
        PRAGMA journal_mode=WAL;

        CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);

        CREATE TABLE IF NOT EXISTS users (
            user_id    INTEGER PRIMARY KEY,
            username   TEXT DEFAULT '',
            full_name  TEXT DEFAULT '',
            is_banned  INTEGER DEFAULT 0,
            verified   INTEGER DEFAULT 0,
            sec_code   TEXT DEFAULT '',
            created_at TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS balances (
            user_id INTEGER, coin TEXT, amount REAL DEFAULT 0,
            PRIMARY KEY (user_id, coin)
        );

        CREATE TABLE IF NOT EXISTS deposit_addr (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER, coin TEXT, address TEXT UNIQUE, privkey TEXT,
            expected REAL DEFAULT 0, received REAL DEFAULT 0, pending_bal REAL DEFAULT 0,
            status TEXT DEFAULT 'waiting',
            created_at TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS wallet_tx (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER, type TEXT, coin TEXT, amount REAL, fee REAL DEFAULT 0,
            counterpart INTEGER, tx_hash TEXT, note TEXT,
            created_at TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS deals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code TEXT UNIQUE, buyer_id INTEGER, seller_id INTEGER, creator_id INTEGER,
            amount REAL, coin TEXT, description TEXT,
            status TEXT DEFAULT 'confirmed', admin_deadline TEXT, chat_id INTEGER DEFAULT 0,
            created_at TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS txlog (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            deal_id INTEGER, type TEXT, amount REAL, coin TEXT,
            from_uid INTEGER, to_uid INTEGER, tx_hash TEXT, note TEXT,
            created_at TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS withdrawals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER, coin TEXT, amount REAL, fee REAL, net REAL,
            address TEXT, status TEXT DEFAULT 'pending', tx_hash TEXT,
            created_at TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS collateral (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER UNIQUE, coin TEXT, amount REAL, usd_value REAL,
            kind TEXT, active INTEGER DEFAULT 1,
            created_at TEXT DEFAULT (datetime('now'))
        );
        """)
        # Eski veritabanları için geçiş
        for stmt in (
            "ALTER TABLE users ADD COLUMN verified INTEGER DEFAULT 0",
            "ALTER TABLE users ADD COLUMN sec_code TEXT DEFAULT ''",
            "ALTER TABLE deposit_addr ADD COLUMN pending_bal REAL DEFAULT 0",
            "ALTER TABLE collateral ADD COLUMN granted_amt REAL DEFAULT 0",
        ):
            try:
                await db.execute(stmt)
            except Exception:
                pass
        await db.commit()


async def cfg_get(key: str, default=None):
    async with aiosqlite.connect(DB_PATH) as db:
        async with db.execute("SELECT value FROM settings WHERE key=?", (key,)) as c:
            row = await c.fetchone()
            if row:
                try: return json.loads(row[0])
                except Exception: return row[0]
            return default

async def cfg_set(key: str, value) -> None:
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)", (key, json.dumps(value)))
        await db.commit()

async def cfg_del(key: str) -> None:
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("DELETE FROM settings WHERE key=?", (key,))
        await db.commit()

async def one(q: str, p: tuple = ()) -> Optional[Dict]:
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(q, p) as c:
            row = await c.fetchone()
            return dict(row) if row else None

async def many(q: str, p: tuple = ()) -> List[Dict]:
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(q, p) as c:
            return [dict(r) for r in await c.fetchall()]

async def exe(q: str, p: tuple = ()) -> int:
    async with aiosqlite.connect(DB_PATH) as db:
        cur = await db.execute(q, p)
        await db.commit()
        return cur.lastrowid

async def exec_count(q: str, p: tuple = ()) -> int:
    """Etkilenen satır sayısını döndürür (atomik durum geçişleri için)."""
    async with aiosqlite.connect(DB_PATH) as db:
        cur = await db.execute(q, p)
        await db.commit()
        return cur.rowcount

# ── Ayar kısayolları ──
async def get_group_id() -> int:
    v = await cfg_get("group_id", GROUP_ID_ENV)
    try: return int(v)
    except Exception: return 0

def usd_fmt(v: float) -> str:
    v = float(v)
    return f"{v:,.0f}" if abs(v - round(v)) < 0.005 else f"{v:,.2f}"

async def get_teminat_channel() -> int:
    v = await cfg_get("teminat_channel_id", 0)
    try: v = int(v)
    except Exception: v = 0
    return v or TEMINAT_CHANNEL_ENV

async def announce(bot: Bot, text: str) -> None:
    """Teminat hareketlerini duyuru kanalına yazar (kanal ayarlı değilse sessizce geçer)."""
    cid = await get_teminat_channel()
    if not cid: return
    try:
        await bot.send_message(cid, text, disable_web_page_preview=True)
    except Exception as e:
        log.warning("Teminat duyurusu gönderilemedi (%s): %s", cid, e)

async def get_backup_group() -> int:
    v = await cfg_get("backup_group_id", 0)
    try: v = int(v)
    except Exception: v = 0
    return v or BACKUP_GROUP_ENV

async def contact_url() -> str:
    u = str(await cfg_get("contact_admin", CONTACT_ADMIN)).lstrip("@")
    return f"https://t.me/{u}"

async def community_link() -> str:
    return await cfg_get("community_link", COMMUNITY_LINK) or ""

# ═══════════════════════════════════════════════════════════
#  BAKİYE YARDIMCILARI
# ═══════════════════════════════════════════════════════════

async def get_balance(user_id: int, coin: str) -> float:
    row = await one("SELECT amount FROM balances WHERE user_id=? AND coin=?", (user_id, normalize_coin(coin)))
    return row["amount"] if row else 0.0

async def add_balance(user_id: int, coin: str, amount: float) -> float:
    coin = normalize_coin(coin)
    await exe("""
        INSERT INTO balances(user_id, coin, amount) VALUES(?,?,?)
        ON CONFLICT(user_id, coin) DO UPDATE SET amount = amount + ?
    """, (user_id, coin, amount, amount))
    return await get_balance(user_id, coin)

async def sub_balance(user_id: int, coin: str, amount: float) -> bool:
    """Atomik düşüm (yarış durumuna karşı güvenli)."""
    rc = await exec_count(
        "UPDATE balances SET amount = amount - ? WHERE user_id=? AND coin=? AND amount >= ?",
        (amount, user_id, normalize_coin(coin), amount - 0.000001),
    )
    return rc > 0

async def all_balances(user_id: int) -> Dict[str, float]:
    rows = await many("SELECT coin, amount FROM balances WHERE user_id=? AND amount > 0.000001", (user_id,))
    return {r["coin"]: r["amount"] for r in rows}

async def log_wallet_tx(user_id: int, type_: str, coin: str, amount: float, fee: float = 0,
                        counterpart: int = None, tx_hash: str = None, note: str = None) -> None:
    await exe(
        "INSERT INTO wallet_tx(user_id,type,coin,amount,fee,counterpart,tx_hash,note) VALUES(?,?,?,?,?,?,?,?)",
        (user_id, type_, normalize_coin(coin), amount, fee, counterpart, tx_hash, note),
    )

# ═══════════════════════════════════════════════════════════
#  FİYATLAR
# ═══════════════════════════════════════════════════════════

_price_cache: Dict = {"t": 0.0, "d": {}}

_UA = {"User-Agent": "Mozilla/5.0 (compatible; AhbapBot/6.2)", "Accept": "application/json"}

async def _get(url: str, headers: dict = None) -> dict:
    try:
        async with aiohttp.ClientSession() as s:
            async with s.get(url, headers={**_UA, **(headers or {})}, timeout=aiohttp.ClientTimeout(total=8)) as r:
                if r.status != 200:
                    log.warning("HTTP %s → %s", url, r.status)
                    return {}
                return await r.json(content_type=None)
    except Exception as e:
        log.warning("HTTP %s: %s", url, e)
        return {}

# Her coin için sırayla denenen fiyat kaynakları (biri engellenir/limitlenirse diğerine geçer)
_PRICE_SOURCES = {
    "TRX": [
        ("https://api.coinbase.com/v2/prices/TRX-USD/spot",            lambda d: d["data"]["amount"]),
        ("https://www.okx.com/api/v5/market/ticker?instId=TRX-USDT",   lambda d: d["data"][0]["last"]),
        ("https://api.kucoin.com/api/v1/market/orderbook/level1?symbol=TRX-USDT", lambda d: d["data"]["price"]),
        ("https://api.binance.com/api/v3/ticker/price?symbol=TRXUSDT", lambda d: d["price"]),
        ("https://api.coingecko.com/api/v3/simple/price?ids=tron&vs_currencies=usd", lambda d: d["tron"]["usd"]),
    ],
    "ETH": [
        ("https://api.coinbase.com/v2/prices/ETH-USD/spot",            lambda d: d["data"]["amount"]),
        ("https://www.okx.com/api/v5/market/ticker?instId=ETH-USDT",   lambda d: d["data"][0]["last"]),
        ("https://api.kucoin.com/api/v1/market/orderbook/level1?symbol=ETH-USDT", lambda d: d["data"]["price"]),
        ("https://api.binance.com/api/v3/ticker/price?symbol=ETHUSDT", lambda d: d["price"]),
        ("https://api.coingecko.com/api/v3/simple/price?ids=ethereum&vs_currencies=usd", lambda d: d["ethereum"]["usd"]),
    ],
}
PRICE_STALE_MAX = 1800      # fiyat alınamazsa son bilinen fiyat en fazla 30 dk kullanılır

async def _fetch_price(coin: str) -> Optional[float]:
    for url, parse in _PRICE_SOURCES[coin]:
        d = await _get(url)
        try:
            v = float(parse(d))
            if v > 0:
                return v
        except Exception:
            continue
    return None

async def get_prices() -> Dict[str, float]:
    """USD fiyatları (2 dk önbellek, çoklu kaynak). Alınamazsa 30 dk'ya kadar son bilinen değer."""
    now = time.time()
    if now - _price_cache["t"] < 120 and _price_cache["d"].get("TRX"):
        return _price_cache["d"]
    trx, eth = await asyncio.gather(_fetch_price("TRX"), _fetch_price("ETH"))
    old = _price_cache["d"] or {}
    fresh_ok = bool(trx or eth)
    p = {"USDT_TRC20": 1.0}
    stale_ok = now - _price_cache["t"] < PRICE_STALE_MAX
    for k, v in (("TRX", trx), ("ETH", eth)):
        if v: p[k] = v
        elif old.get(k) and stale_ok: p[k] = old[k]
    if fresh_ok:
        _price_cache.update(t=now, d=p)
    else:
        log.error("Hiçbir kaynaktan fiyat alınamadı (TRX/ETH).")
    return p

# ═══════════════════════════════════════════════════════════
#  CÜZDAN ÜRETİCİ  (sahte adres üretimi YOK — kütüphane yoksa hata verir)
# ═══════════════════════════════════════════════════════════

def gen_tron() -> Tuple[str, str]:
    from tronpy.keys import PrivateKey
    pk = PrivateKey(secrets.token_bytes(32))
    return pk.public_key.to_base58check_address(), pk.hex()

def gen_eth() -> Tuple[str, str]:
    from eth_account import Account
    a = Account.create(extra_entropy=secrets.token_hex(32))
    return a.address, a.key.hex()

def make_addr(coin: str) -> Tuple[str, str]:
    c = normalize_coin(coin)
    if c in ("TRX", "USDT_TRC20"): return gen_tron()
    if c == "ETH":                  return gen_eth()
    raise ValueError(f"Desteklenmeyen coin: {coin}")

# ═══════════════════════════════════════════════════════════
#  BLOCKCHAIN
# ═══════════════════════════════════════════════════════════

async def chain_bal_trx(addr: str) -> float:
    h = {"TRON-PRO-API-KEY": TRON_API_KEY} if TRON_API_KEY else {}
    d = await _get(f"https://api.trongrid.io/v1/accounts/{addr}", h)
    try: return d.get("data", [{}])[0].get("balance", 0) / 1_000_000
    except Exception: return 0.0

async def chain_bal_usdt(addr: str) -> float:
    h = {"TRON-PRO-API-KEY": TRON_API_KEY} if TRON_API_KEY else {}
    d = await _get(f"https://api.trongrid.io/v1/accounts/{addr}/tokens", h)
    for t in d.get("data", []):
        if t.get("tokenId") == USDT_CONTRACT or t.get("tokenAbbr") == "USDT":
            return float(t.get("balance", 0)) / 1_000_000
    return 0.0

async def chain_bal_eth(addr: str) -> float:
    try:
        async with aiohttp.ClientSession() as s:
            async with s.post("https://cloudflare-eth.com",
                              json={"jsonrpc": "2.0", "method": "eth_getBalance", "params": [addr, "latest"], "id": 1},
                              timeout=aiohttp.ClientTimeout(total=12)) as r:
                d = await r.json()
                return int(d.get("result", "0x0"), 16) / 1e18
    except Exception:
        return 0.0

async def chain_balance(coin: str, addr: str) -> float:
    c = normalize_coin(coin)
    if c == "TRX":        return await chain_bal_trx(addr)
    if c == "USDT_TRC20": return await chain_bal_usdt(addr)
    if c == "ETH":        return await chain_bal_eth(addr)
    return 0.0

def _send_tron_sync(from_addr, privkey, to_addr, amount, coin):
    from tronpy import Tron
    from tronpy.keys import PrivateKey
    from tronpy.providers import HTTPProvider
    provider = HTTPProvider(api_key=TRON_API_KEY) if TRON_API_KEY else None
    client = Tron(provider=provider)
    pk = PrivateKey(bytes.fromhex(privkey))
    sun = int(round(amount * 1_000_000))
    if coin == "TRX":
        txn = client.trx.transfer(from_addr, to_addr, sun).memo("AhbapWallet").build().sign(pk)
    else:
        contract = client.get_contract(USDT_CONTRACT)
        txn = contract.functions.transfer(to_addr, sun).with_owner(from_addr).fee_limit(20_000_000).build().sign(pk)
    res = txn.broadcast().wait()
    return res.get("id") or res.get("txid")

async def send_tron(from_addr: str, privkey: str, to_addr: str, amount: float, coin: str) -> Optional[str]:
    try:
        return await asyncio.to_thread(_send_tron_sync, from_addr, privkey, to_addr, amount, coin)
    except Exception as e:
        log.error("Tron send: %s", e)
        return None

def _send_eth_sync(privkey, to_addr, amount):
    from eth_account import Account
    from web3 import Web3
    w3 = Web3(Web3.HTTPProvider("https://cloudflare-eth.com"))
    acct = Account.from_key(privkey)
    tx = {"to": to_addr, "value": w3.to_wei(amount, "ether"), "gas": 21000,
          "gasPrice": w3.eth.gas_price, "nonce": w3.eth.get_transaction_count(acct.address), "chainId": 1}
    signed = acct.sign_transaction(tx)
    raw = getattr(signed, "raw_transaction", None) or signed.rawTransaction
    return w3.eth.send_raw_transaction(raw).hex()

async def send_eth(privkey: str, to_addr: str, amount: float) -> Optional[str]:
    try:
        return await asyncio.to_thread(_send_eth_sync, privkey, to_addr, amount)
    except Exception as e:
        log.error("ETH send: %s", e)
        return None

async def send_crypto(coin: str, from_addr: str, privkey: str, to_addr: str, amount: float) -> Optional[str]:
    c = normalize_coin(coin)
    if c in ("TRX", "USDT_TRC20"): return await send_tron(from_addr, privkey, to_addr, amount, c)
    if c == "ETH":                  return await send_eth(privkey, to_addr, amount)
    return None

async def master_send(coin: str, to_addr: str, amount: float) -> Optional[str]:
    c = normalize_coin(coin)
    if c in ("TRX", "USDT_TRC20"): return await send_crypto(c, MASTER_TRX_ADDR, MASTER_TRX_KEY, to_addr, amount)
    if c == "ETH":                  return await send_eth(MASTER_ETH_KEY, to_addr, amount)
    return None

# ═══════════════════════════════════════════════════════════
#  YARDIMCILAR
# ═══════════════════════════════════════════════════════════

def gen_code() -> str:
    return secrets.token_hex(6).upper()

def is_admin(uid: int) -> bool:
    return uid in ADMIN_IDS

def is_group(msg: Message) -> bool:
    return msg.chat.type in ("group", "supergroup")

def ikb(*rows, home: bool = False) -> InlineKeyboardMarkup:
    """(metin, callback_data veya URL) çiftlerinden klavye. home=True → altına Ana Menü ekler."""
    kb = []
    for row in rows:
        r = []
        for t, v in row:
            if v.startswith(("http://", "https://", "tg://")):
                r.append(InlineKeyboardButton(text=t, url=v))
            else:
                r.append(InlineKeyboardButton(text=t, callback_data=v))
        kb.append(r)
    if home:
        kb.append([InlineKeyboardButton(text="🏠 Ana Menü", callback_data="menu")])
    return InlineKeyboardMarkup(inline_keyboard=kb)

def fmt_bal(bals: Dict[str, float]) -> str:
    if not bals:
        return "Bakiye yok"
    return "\n".join(f"  {COIN_EMOJI.get(c, '💰')} {coin_display(c)}: <b>{num(v)}</b>" for c, v in bals.items())

_WORDS_A = ["HIZLI", "GÜÇLÜ", "ALTIN", "GÜMÜŞ", "PARLAK", "SESSİZ", "CESUR", "AKILLI", "DEMİR", "KARLI"]
_WORDS_B = ["YILDIZ", "ASLAN", "KARTAL", "ŞİMŞEK", "KALKAN", "OKYANUS", "DAĞ", "KURT", "FIRTINA", "GÜNEŞ"]

async def ensure_user(user) -> None:
    code = f"{random.choice(_WORDS_A)} {random.choice(_WORDS_B)} {random.randint(10, 99)}"
    await exe(
        """INSERT INTO users(user_id,username,full_name,sec_code) VALUES(?,?,?,?)
           ON CONFLICT(user_id) DO UPDATE SET username=excluded.username, full_name=excluded.full_name""",
        (user.id, user.username or "", user.full_name or "", code),
    )
    await exe("UPDATE users SET sec_code=? WHERE user_id=? AND (sec_code IS NULL OR sec_code='')", (code, user.id))
    if is_admin(user.id):
        await exe("UPDATE users SET verified=1 WHERE user_id=?", (user.id,))

async def get_username(uid: int) -> str:
    row = await one("SELECT username, full_name FROM users WHERE user_id=?", (uid,))
    if row:
        if row["username"]: return f"@{row['username']}"
        if row["full_name"]: return esc(row["full_name"])
    return f"#{uid}"

async def safe_edit(call: CallbackQuery, text: str, kb: InlineKeyboardMarkup = None) -> None:
    """Mesaj düzenlenemiyorsa (GIF/medya) silip yenisini gönderir."""
    try:
        await call.message.edit_text(text, reply_markup=kb)
    except Exception as e:
        if "not modified" in str(e).lower():
            return
        try: await call.message.delete()
        except Exception: pass
        await call.message.answer(text, reply_markup=kb)

async def resolve_target(msg: Message, text: str):
    """Mesajdaki ilk mention'dan (user_id, ad, (başlangıç, bitiş)) döndürür."""
    for e in (msg.entities or []):
        if e.type == "text_mention" and e.user:
            await ensure_user(e.user)
            return e.user.id, e.user.full_name or str(e.user.id), (e.offset, e.offset + e.length)
        if e.type == "mention":
            uname = text[e.offset + 1:e.offset + e.length]
            row = await one("SELECT user_id FROM users WHERE LOWER(username)=LOWER(?)", (uname,))
            return (row["user_id"] if row else None), f"@{uname}", (e.offset, e.offset + e.length)
    return None, None, None

# ═══════════════════════════════════════════════════════════
#  ANA MENÜ
# ═══════════════════════════════════════════════════════════

async def main_text(uid: int) -> str:
    u = await one("SELECT username, full_name, sec_code FROM users WHERE user_id=?", (uid,)) or {}
    name = f"@{u['username']}" if u.get("username") else esc(u.get("full_name") or "Kullanıcı")
    return (
        f"🔴 <b>İyi günler, {name}</b>\n\n"
        f"Ne yapmak istersin?\n"
        f"<i>İlk kez geldiysen /rehber her şeyi adım adım anlatır.</i>\n\n"
        f"🔐 Güvenlik kodun: <b>{esc(u.get('sec_code') or '-')}</b>\n"
        f"🆔 ID: <code>{uid}</code>"
    )

async def main_kb(uid: int) -> InlineKeyboardMarkup:
    link = await community_link()
    comm = ("💬 Topluluk", link) if link else ("💬 Topluluk", "community")
    rows = [
        [("💵 Cüzdan", "wallet"),          ("👀 Anonim Takas", "svc:anon")],
        [("💶 TL Çekim", "svc:tl"),        ("⭐ TG Premium", "svc:prem")],
        [("📊 İşlem Geçmişi", "history"),  ("⚡ Komisyonlar", "fees")],
        [("🛡 Güvenlik & Dil", "security"), comm],
    ]
    if is_admin(uid):
        rows.append([("👑 Admin Panel", "adm:home")])
    return ikb(*rows)

async def send_main(bot: Bot, chat_id: int, uid: int) -> None:
    text, kb = await main_text(uid), await main_kb(uid)
    gif = await cfg_get("gif")
    if gif:
        try:
            if gif.get("type") == "video":
                await bot.send_video(chat_id, gif["id"], caption=text, reply_markup=kb)
            else:
                await bot.send_animation(chat_id, gif["id"], caption=text, reply_markup=kb)
            return
        except Exception as e:
            log.warning("GIF gönderilemedi: %s", e)
    await bot.send_message(chat_id, text, reply_markup=kb)

# ═══════════════════════════════════════════════════════════
#  FSM STATES
# ═══════════════════════════════════════════════════════════

class WithdrawFSM(StatesGroup):
    coin = State(); amount = State(); address = State(); confirm = State()

class AdminFSM(StatesGroup):
    send_to = State(); send_amt = State(); broadcast = State()
    add_bal_uid = State(); add_bal_coin = State(); add_bal_amt = State()
    gif = State(); set_value = State(); restore = State()
    emoji = State(); emoji_bulk = State(); emoji_add = State()

user_r  = Router()
admin_r = Router()

# ═══════════════════════════════════════════════════════════
#  MIDDLEWARE — kullanıcı kaydı, ban, robot doğrulama (sadece DM)
# ═══════════════════════════════════════════════════════════

class GateMW(BaseMiddleware):
    async def __call__(self, handler, event, data):
        user = data.get("event_from_user")
        if user is None or user.is_bot:
            return await handler(event, data)
        await ensure_user(user)
        u = await one("SELECT is_banned, verified FROM users WHERE user_id=?", (user.id,)) or {}

        if isinstance(event, Message):
            private = event.chat.type == "private"
            if u.get("is_banned"):
                if private: await event.answer("🚫 Hesabınız yasaklandı.")
                return
            if private and not u.get("verified") and not (event.text or "").startswith("/start"):
                await event.answer("🤖 Önce /start yazıp robot doğrulamasını tamamlayın.")
                return
        elif isinstance(event, CallbackQuery):
            if u.get("is_banned"):
                await event.answer("🚫 Hesabınız yasaklandı.", show_alert=True)
                return
            private = event.message is not None and event.message.chat.type == "private"
            if private and not u.get("verified") and not (event.data or "").startswith("cap:"):
                await event.answer("🤖 Önce /start ile doğrulama yapın.", show_alert=True)
                return
        return await handler(event, data)

user_r.message.outer_middleware(GateMW())
user_r.callback_query.outer_middleware(GateMW())

# ═══════════════════════════════════════════════════════════
#  /start — ROBOT DOĞRULAMA
# ═══════════════════════════════════════════════════════════

CAPTCHA = [("🐶", "köpek"), ("🍕", "pizza"), ("📱", "telefon"), ("⭐", "yıldız"),
           ("✈️", "uçak"), ("⚽", "futbol topu"), ("☀️", "güneş"), ("🏠", "ev")]
_captcha: Dict[int, int] = {}

def captcha_content(uid: int) -> Tuple[str, InlineKeyboardMarkup]:
    order = list(range(len(CAPTCHA)))
    random.shuffle(order)
    ans = random.choice(order)
    _captcha[uid] = ans
    emo, name = CAPTCHA[ans]
    rows = [[(CAPTCHA[i][0], f"cap:{i}") for i in order[k:k + 4]] for k in range(0, 8, 4)]
    text = (
        "🤖 <b>Robot Doğrulama</b>\n\n"
        "Güvenliğiniz için hesabınız oluşturulmadan önce kısa bir doğrulama gerekir.\n\n"
        f"👉 Aşağıdaki butonlardan {emo} <b>{name}</b> olana dokunun."
    )
    return text, ikb(*rows)

@user_r.message(F.text.regexp(r"^/start(@\w+)?(\s|$)"))
async def cmd_start(msg: Message, state: FSMContext, bot: Bot) -> None:
    await state.clear()
    if msg.chat.type != "private":
        await msg.answer(f"👋 {BRAND} için bana özelden yazın.")
        return
    u = await one("SELECT verified FROM users WHERE user_id=?", (msg.from_user.id,))
    if u and u["verified"]:
        await send_main(bot, msg.chat.id, msg.from_user.id)
    else:
        text, kb = captcha_content(msg.from_user.id)
        await msg.answer(text, reply_markup=kb)

@user_r.callback_query(F.data.startswith("cap:"))
async def cap_cb(call: CallbackQuery, bot: Bot) -> None:
    uid = call.from_user.id
    pick = int(call.data.split(":")[1])
    if _captcha.get(uid) == pick:
        _captcha.pop(uid, None)
        await exe("UPDATE users SET verified=1 WHERE user_id=?", (uid,))
        await safe_edit(call, "✅ <b>Robot doğrulaması başarılı!</b>\n\nHesabınız hazırlanıyor...")
        await send_main(bot, call.message.chat.id, uid)
        await call.answer()
    else:
        text, kb = captcha_content(uid)
        await call.answer("❌ Yanlış butona dokundunuz, tekrar deneyin.", show_alert=True)
        await safe_edit(call, text, kb)

@user_r.callback_query(F.data == "menu")
async def menu_cb(call: CallbackQuery, state: FSMContext, bot: Bot) -> None:
    await state.clear()
    try: await call.message.delete()
    except Exception: pass
    await send_main(bot, call.message.chat.id, call.from_user.id)
    await call.answer()

@user_r.callback_query(F.data == "community")
async def community_cb(call: CallbackQuery) -> None:
    await call.answer("💬 Topluluk linki yakında eklenecek.", show_alert=True)

# ═══════════════════════════════════════════════════════════
#  /rehber  &  /yardim
# ═══════════════════════════════════════════════════════════

GUIDE = (
    f"📘 <b>{BRAND} Rehberi</b>\n\n"
    "1️⃣ <b>Cüzdan → Yatır</b> ile coin seçip size özel adrese gönderim yapın; bakiyeniz otomatik yüklenir.\n"
    "2️⃣ <b>Cüzdan → Çek</b> ile coin, miktar ve adres girin; talep admin onayına düşer.\n"
    "3️⃣ Güvenli ticaret için resmi grupta:\n"
    "<code>/tic [miktar] [coin] @kullanici [açıklama]</code>\n"
    "<i>Örnek: /tic 24 USDT @kullanici sanal kart</i>\n<i>veya: /ticaret 24 USDT @kullanici sanal kart</i>\n"
    "Tutar escrow'da bekler; teslim sonrası alıcı <code>/ticaret onay KOD</code> yazar.\n"
    "4️⃣ Teminat bırakıp listeye girmek için:\n"
    f"<code>/teminat [miktar] [USDT|TRX] [TÜR]</code> (min {MIN_COLLATERAL_USD:g}$)\n"
    "5️⃣ Listeyi görmek için grupta <code>/tlist</code>\n\n"
    "🆘 Sorun olursa Ana Menü → hizmet butonlarından admin ile iletişime geçin."
)

@user_r.message(Command("rehber"))
async def cmd_rehber(msg: Message) -> None:
    await msg.answer(GUIDE, reply_markup=ikb(home=True) if msg.chat.type == "private" else None)

@user_r.message(Command("yardim", "help"))
async def cmd_help(msg: Message) -> None:
    await msg.answer(
        "📋 <b>Komutlar</b>\n\n"
        "<b>Resmi grup:</b>\n"
        "<code>/tic [miktar] [coin] @kullanici [açıklama]</code>\n"
        "<code>/tlist</code> — Teminatlı kullanıcılar\n\n"
        "<b>Her yerde:</b>\n"
        "<code>/ticaret onay KOD</code> · <code>/ticaret iptal KOD</code> (sadece satıcı) · <code>/ticaret sorgula KOD</code>\n"
        "<code>/ticaretlerim</code>\n"
        "<code>/teminat [miktar] [USDT|TRX] [TÜR]</code> · <code>/aktif</code> · <code>/pasif</code>\n"
        "<code>/send @kullanici miktar COIN</code>\n\n"
        "<b>DM:</b> /start → menü (Cüzdan, Yatır, Çek)"
    )

# ═══════════════════════════════════════════════════════════
#  CÜZDAN
# ═══════════════════════════════════════════════════════════

async def wallet_content(uid: int) -> Tuple[str, InlineKeyboardMarkup]:
    bals = await all_balances(uid)
    prices = await get_prices()
    show = {c: bals.get(c, 0.0) for c in ("TRX", "USDT_TRC20")}
    for c, v in bals.items():
        show[c] = v
    total, lines = 0.0, []
    for c, v in show.items():
        usd = v * prices.get(c, 0.0)
        total += usd
        lines.append(f"• {num(v)} {coin_display(c)} ({usd:.2f}$)")
    text = (
        f"💼 <b>{BRAND} Cüzdanım</b>\n\n"
        f"Toplam değer: ≈ <b>{total:.2f}$</b>\n\n" + "\n".join(lines)
    )
    kb = ikb(
        [("📥 Yatır", "dep"), ("📤 Çek", "wd")],
        [("⚡ Anında Çevirim", "swap")],
        [("🔋 Enerji Kirala", "svc:energy"), ("⏳ Bekleyenler", "pending")],
        home=True,
    )
    return text, kb

@user_r.callback_query(F.data == "wallet")
async def wallet_cb(call: CallbackQuery, state: FSMContext) -> None:
    await state.clear()
    text, kb = await wallet_content(call.from_user.id)
    await safe_edit(call, text, kb)
    await call.answer()

# ── Anında Çevirim: USDT → TRX (otomatik, güncel kur) ──
def _swap_quote(usdt: float, trx_price: float) -> Tuple[float, float]:
    fee_usdt = usdt * SWAP_FEE_PERCENT / 100
    return fee_usdt, (usdt - fee_usdt) / trx_price

@user_r.callback_query(F.data == "swap")
async def swap_menu(call: CallbackQuery, state: FSMContext) -> None:
    await state.clear()
    bal = await get_balance(call.from_user.id, "USDT_TRC20")
    price = (await get_prices()).get("TRX")
    if not price:
        await call.answer("⚠️ Güncel kur alınamadı, biraz sonra tekrar deneyin.", show_alert=True); return
    fee_line = f"\n💸 Komisyon: <b>%{SWAP_FEE_PERCENT:g}</b>" if SWAP_FEE_PERCENT else ""
    text = (f"⚡ <b>Anında Çevirim</b>\n\nUSDT bakiyenizi anında <b>TRX</b>'e çevirin.\n\n"
            f"💎 USDT bakiyeniz: <b>{num(bal)}</b>\n📈 Kur: 1 TRX = <b>{price:.4f}$</b>{fee_line}\n"
            f"🔻 Minimum: <b>{SWAP_MIN_USDT:g} USDT</b>")
    if bal + 1e-9 < SWAP_MIN_USDT:
        await safe_edit(call, text + "\n\n❌ Çevirmek için yeterli USDT bakiyeniz yok.",
                        ikb([("📥 Yatır", "dep")], [("⬅️ Cüzdan", "wallet")], home=True))
    else:
        await safe_edit(call, text + "\n\nNe kadarını çevirmek istersiniz?",
                        ikb([("25%", "swapq:25"), ("50%", "swapq:50")],
                            [("75%", "swapq:75"), ("Tümü", "swapq:100")],
                            [("⬅️ Cüzdan", "wallet")], home=True))
    await call.answer()

@user_r.callback_query(F.data.startswith("swapq:"))
async def swap_quote_cb(call: CallbackQuery) -> None:
    pct = int(call.data.split(":")[1])
    bal = await get_balance(call.from_user.id, "USDT_TRC20")
    amt = bal if pct >= 100 else round(bal * pct / 100, 6)
    price = (await get_prices()).get("TRX")
    if not price:
        await call.answer("⚠️ Güncel kur alınamadı.", show_alert=True); return
    if amt + 1e-9 < SWAP_MIN_USDT:
        await call.answer(f"Minimum {SWAP_MIN_USDT:g} USDT çevrilebilir.", show_alert=True); return
    fee, trx = _swap_quote(amt, price)
    await safe_edit(
        call,
        f"⚡ <b>Çevirim Onayı</b>\n\n📤 Verilen: <b>{num(amt)} USDT</b>\n📥 Alınacak: <b>≈ {num(round(trx, 6))} TRX</b>\n"
        f"📈 Kur: 1 TRX = {price:.4f}$" + (f"\n💸 Komisyon: {num(fee)} USDT" if fee else "") +
        "\n\n<i>Kur onay anında yeniden okunur; küçük fark olabilir.</i>",
        ikb([("✅ Onayla", f"swapok:{pct}")], [("⬅️ Geri", "swap")], home=True),
    )
    await call.answer()

@user_r.callback_query(F.data.startswith("swapok:"))
async def swap_confirm_cb(call: CallbackQuery) -> None:
    uid = call.from_user.id
    pct = int(call.data.split(":")[1])
    price = (await get_prices()).get("TRX")
    if not price:
        await call.answer("⚠️ Güncel kur alınamadı.", show_alert=True); return
    bal = await get_balance(uid, "USDT_TRC20")
    amt = bal if pct >= 100 else round(bal * pct / 100, 6)
    if amt + 1e-9 < SWAP_MIN_USDT:
        await call.answer("Yetersiz bakiye.", show_alert=True); return
    fee, trx = _swap_quote(amt, price)
    trx = round(trx, 6)
    if trx <= 0 or not await sub_balance(uid, "USDT_TRC20", amt):
        await call.answer("❌ Bakiye yetersiz veya işlem başarısız.", show_alert=True); return
    try:
        await add_balance(uid, "TRX", trx)
    except Exception:
        await add_balance(uid, "USDT_TRC20", amt)
        await call.answer("❌ Çevirim başarısız, bakiyeniz iade edildi.", show_alert=True); return
    await log_wallet_tx(uid, "swap_out", "USDT_TRC20", amt, fee=fee, note=f"USDT→TRX @{price:.4f}")
    await log_wallet_tx(uid, "swap_in", "TRX", trx, note=f"USDT→TRX @{price:.4f}")
    await safe_edit(
        call,
        f"✅ <b>Çevirim Tamamlandı!</b>\n\n📤 {num(amt)} USDT\n📥 <b>{num(trx)} TRX</b>\n📈 Kur: 1 TRX = {price:.4f}$\n\n"
        f"💎 Yeni USDT: <b>{num(await get_balance(uid, 'USDT_TRC20'))}</b>\n⚡ Yeni TRX: <b>{num(await get_balance(uid, 'TRX'))}</b>",
        ikb([("⚡ Tekrar Çevir", "swap")], [("⬅️ Cüzdan", "wallet")], home=True),
    )
    await call.answer("✅ Çevrildi")

# ── Yatırma ──
@user_r.callback_query(F.data == "dep")
async def dep_menu(call: CallbackQuery) -> None:
    await safe_edit(
        call, "📥 <b>Bakiye Yatır</b>\n\nHangi kripto ile yatırmak istiyorsunuz?",
        ikb([("💎 USDT TRC20", "dep:USDT_TRC20"), ("⚡ TRX", "dep:TRX")],
            [("🔷 ETH", "dep:ETH")], [("⬅️ Cüzdan", "wallet")], home=True),
    )
    await call.answer()

@user_r.callback_query(F.data.startswith("dep:"))
async def dep_coin_select(call: CallbackQuery) -> None:
    coin = call.data.split(":")[1]
    if coin not in PICK_COINS:
        await call.answer("Desteklenmiyor", show_alert=True); return
    uid = call.from_user.id
    existing = await one("SELECT * FROM deposit_addr WHERE user_id=? AND coin=? AND status='waiting'", (uid, coin))
    if existing:
        addr = existing["address"]
    else:
        try:
            addr, privkey = make_addr(coin)
        except Exception as e:
            log.error("Adres üretilemedi: %s", e)
            await call.answer("❌ Adres üretilemedi, admin ile iletişime geçin.", show_alert=True)
            return
        await exe("INSERT INTO deposit_addr(user_id,coin,address,privkey) VALUES(?,?,?,?)", (uid, coin, addr, privkey))
    disp = coin_display(coin)
    await safe_edit(
        call,
        f"📥 <b>{disp} Yatırma Adresi</b>\n\n<code>{addr}</code>\n\n"
        f"✅ Bu adrese gönderin — bakiyeniz otomatik yüklenir.\n"
        f"🔄 Kontrol sıklığı: {MONITOR_SEC} saniye\n\n"
        f"⚠️ Sadece <b>{disp}</b> gönderin! Farklı coin/ağ gönderimleri kaybolur.",
        ikb([("⬅️ Cüzdan", "wallet")], home=True),
    )
    await call.answer()

# ── Çekim ──
@user_r.callback_query(F.data == "wd")
async def wd_start(call: CallbackQuery, state: FSMContext) -> None:
    bals = {c: v for c, v in (await all_balances(call.from_user.id)).items() if c in PICK_COINS}
    if not bals:
        await safe_edit(call, "💸 Çekilecek bakiyeniz yok. Önce <b>Yatır</b> ile bakiye yükleyin.",
                        ikb([("📥 Yatır", "dep")], home=True))
        await call.answer(); return
    await state.set_state(WithdrawFSM.coin)
    btns = [(f"{COIN_BTN.get(c, '💰')} {coin_display(c)} ({num(v)})", f"wd_coin:{c}") for c, v in bals.items()]
    rows = [btns[i:i + 2] for i in range(0, len(btns), 2)]
    await safe_edit(
        call,
        f"📤 <b>Çekim Yap</b>\n\nBakiyeleriniz:\n{fmt_bal(bals)}\n\n"
        f"Hangi coinde çekim yapmak istiyorsunuz?\n💸 Komisyon: %{FEE_PERCENT}",
        ikb(*rows, home=True),
    )
    await call.answer()

@user_r.callback_query(F.data.startswith("wd_coin:"), StateFilter(WithdrawFSM.coin))
async def wd_coin(call: CallbackQuery, state: FSMContext) -> None:
    coin = call.data.split(":")[1]
    bal = await get_balance(call.from_user.id, coin)
    if coin not in PICK_COINS or bal <= 0:
        await call.answer("Bu coinde bakiyeniz yok.", show_alert=True); return
    await state.update_data(coin=coin, bal=bal)
    await state.set_state(WithdrawFSM.amount)
    await safe_edit(
        call,
        f"📤 <b>Çekim — {coin_display(coin)}</b>\n\n"
        f"Mevcut bakiye: <b>{num(bal)} {coin_display(coin)}</b>\nKomisyon: %{FEE_PERCENT}\n\n"
        f"Çekmek istediğiniz <b>miktarı</b> yazın:\n<i>Tümü için: all · Vazgeçmek için: iptal</i>",
        ikb(home=True),
    )
    await call.answer()

@user_r.message(StateFilter(WithdrawFSM.amount), F.text, ~F.text.startswith("/"))
async def wd_amount(msg: Message, state: FSMContext) -> None:
    data = await state.get_data()
    bal, text = data["bal"], msg.text.strip().lower()
    if text == "iptal":
        await state.clear(); await msg.answer("❌ İptal edildi.", reply_markup=ikb(home=True)); return
    if text == "all":
        amount = bal
    else:
        try:
            amount = float(text.replace(",", "."))
            if amount <= 0 or amount > bal + 0.000001:
                raise ValueError
        except ValueError:
            await msg.answer(f"❌ Geçersiz miktar. Maksimum: <b>{num(bal)}</b>\n<i>Vazgeçmek için: iptal</i>")
            return
    await state.update_data(amount=amount)
    await state.set_state(WithdrawFSM.address)
    await msg.answer(
        f"📤 Miktar: <b>{num(amount)} {coin_display(data['coin'])}</b>\n\n"
        f"Göndereceğiniz <b>{coin_display(data['coin'])}</b> cüzdan <b>adresini</b> yazın:"
    )

@user_r.message(StateFilter(WithdrawFSM.address), F.text, ~F.text.startswith("/"))
async def wd_address(msg: Message, state: FSMContext) -> None:
    data, addr = await state.get_data(), msg.text.strip()
    coin = data["coin"]
    if addr.lower() == "iptal":
        await state.clear(); await msg.answer("❌ İptal edildi.", reply_markup=ikb(home=True)); return
    valid = (
        (coin in ("TRX", "USDT_TRC20") and re.fullmatch(r"T[1-9A-HJ-NP-Za-km-z]{33}", addr)) or
        (coin == "ETH" and re.fullmatch(r"0x[0-9a-fA-F]{40}", addr))
    )
    if not valid:
        await msg.answer(f"❌ Geçersiz {coin_display(coin)} adresi. Tekrar girin:")
        return
    await state.update_data(address=addr)
    await state.set_state(WithdrawFSM.confirm)
    fee = round(data["amount"] * FEE_PERCENT / 100, 8)
    net = round(data["amount"] - fee, 8)
    await msg.answer(
        f"📤 <b>Çekim Özeti</b>\n\n"
        f"Coin: <b>{coin_display(coin)}</b>\n"
        f"Miktar: <b>{num(data['amount'])}</b>\n"
        f"Komisyon (%{FEE_PERCENT}): <b>{num(fee)}</b>\n"
        f"Net gönderilecek: <b>{num(net)}</b>\n"
        f"Adres: <code>{addr}</code>\n\nOnaylıyor musunuz?",
        reply_markup=ikb([("✅ Onayla", "wd_confirm:yes"), ("❌ Vazgeç", "wd_confirm:no")]),
    )

@user_r.callback_query(F.data.startswith("wd_confirm:"), StateFilter(WithdrawFSM.confirm))
async def wd_confirm(call: CallbackQuery, state: FSMContext, bot: Bot) -> None:
    if call.data.endswith(":no"):
        await state.clear()
        await safe_edit(call, "❌ Çekim iptal edildi.", ikb(home=True)); await call.answer(); return
    data = await state.get_data()
    await state.clear()
    uid, coin, amount, addr = call.from_user.id, data["coin"], data["amount"], data["address"]
    fee = round(amount * FEE_PERCENT / 100, 8)
    net = round(amount - fee, 8)

    if not await sub_balance(uid, coin, amount):          # bakiye son kez kontrol edilir
        await safe_edit(call, "❌ Yetersiz bakiye.", ikb(home=True)); await call.answer(); return

    wid = await exe(
        "INSERT INTO withdrawals(user_id,coin,amount,fee,net,address) VALUES(?,?,?,?,?,?)",
        (uid, coin, amount, fee, net, addr),
    )
    await log_wallet_tx(uid, "withdraw_hold", coin, amount, fee=fee, note=f"Çekim talebi #{wid} → {addr}")

    await safe_edit(
        call,
        f"⏳ <b>Çekim Talebiniz Alındı</b>\n\n"
        f"🧾 Talep no: <b>#{wid}</b>\n"
        f"💰 Gönderilecek: <b>{num(net)} {coin_display(coin)}</b>\n"
        f"📬 Adres: <code>{addr}</code>\n\n"
        f"✅ Talebiniz admin onayına iletildi.\n"
        f"🔗 <b>Çekiminiz ağda göründükten 30 saniye sonra onaylanır.</b>\n"
        f"Durumu <b>Cüzdan → Bekleyenler</b> bölümünden takip edebilirsiniz.",
        ikb([("💼 Cüzdan", "wallet")], home=True),
    )
    await call.answer()
    await notify_admins_withdraw(bot, wid)

async def notify_admins_withdraw(bot: Bot, wid: int) -> None:
    w = await one("SELECT * FROM withdrawals WHERE id=?", (wid,))
    if not w: return
    uname = await get_username(w["user_id"])
    bal_left = await get_balance(w["user_id"], w["coin"])
    text = (
        f"🚨 <b>Yeni Çekim Talebi #{wid}</b>\n\n"
        f"👤 Kullanıcı: {uname} (<code>{w['user_id']}</code>)\n"
        f"💰 Miktar: <b>{num(w['amount'])} {coin_display(w['coin'])}</b>\n"
        f"💸 Komisyon: {num(w['fee'])}\n"
        f"📤 Net gönderilecek: <b>{num(w['net'])}</b>\n"
        f"📬 Adres: <code>{w['address']}</code>\n"
        f"📊 Kalan bakiye: {num(bal_left)}"
    )
    kb = ikb([("✅ Onayla", f"wdadm_ok:{wid}"), ("❌ Reddet", f"wdadm_no:{wid}")])
    for aid in ADMIN_IDS:
        try: await bot.send_message(aid, text, reply_markup=kb)
        except Exception: pass

# ── Bekleyenler ──
@user_r.callback_query(F.data == "pending")
async def pending_cb(call: CallbackQuery) -> None:
    uid = call.from_user.id
    wds = await many("SELECT * FROM withdrawals WHERE user_id=? AND status='pending' ORDER BY id DESC LIMIT 10", (uid,))
    deals = await many("SELECT * FROM deals WHERE (buyer_id=? OR seller_id=?) AND status='confirmed' ORDER BY id DESC LIMIT 10", (uid, uid))
    txt = "⏳ <b>Bekleyenler</b>\n\n"
    if not wds and not deals:
        txt += "Bekleyen işleminiz yok."
    if wds:
        txt += "<b>📤 Çekimler (admin onayı bekliyor)</b>\n"
        for w in wds:
            txt += f"• #{w['id']} — {num(w['net'])} {coin_display(w['coin'])}\n"
        txt += "\n"
    if deals:
        txt += "<b>🤝 Açık Ticaretler</b>\n"
        for d in deals:
            role = "🛒" if d["buyer_id"] == uid else "🏪"
            txt += f"• {role} <code>{d['code']}</code> — {num(d['amount'])} {coin_display(d['coin'])}\n"
    await safe_edit(call, txt, ikb([("⬅️ Cüzdan", "wallet")], home=True))
    await call.answer()

# ── İşlem geçmişi / komisyon / güvenlik ──
@user_r.callback_query(F.data == "history")
async def history_cb(call: CallbackQuery) -> None:
    txs = await many("SELECT * FROM wallet_tx WHERE user_id=? ORDER BY id DESC LIMIT 15", (call.from_user.id,))
    if not txs:
        await safe_edit(call, "📊 <b>İşlem Geçmişi</b>\n\nHenüz işlem yok.", ikb(home=True)); await call.answer(); return
    txt = "📊 <b>Son İşlemler</b>\n\n"
    for t in txs:
        sign = "+" if t["type"] in PLUS_TYPES else "-"
        txt += f"{TX_EMOJI.get(t['type'], '🔄')} {sign}{num(t['amount'])} {coin_display(t['coin'])} · {t['type']} · {t['created_at'][5:16]}\n"
    await safe_edit(call, txt, ikb(home=True))
    await call.answer()

@user_r.callback_query(F.data == "fees")
async def fees_cb(call: CallbackQuery) -> None:
    await safe_edit(
        call,
        f"⚡ <b>Komisyonlar</b>\n\n"
        f"📥 Yatırma: <b>Ücretsiz</b>\n"
        f"📤 Çekim: <b>%{FEE_PERCENT}</b>\n"
        f"🤝 Escrow (ticaret): <b>%{FEE_PERCENT}</b> (onay anında satıcıdan kesilir)\n"
        f"➡️ Kullanıcılar arası transfer: <b>Ücretsiz</b>\n\n"
        f"⏰ Grup yöneticisi onay süresi: <b>{ADMIN_APPROVE_HOURS} saat</b>",
        ikb(home=True),
    )
    await call.answer()

@user_r.callback_query(F.data == "security")
async def security_cb(call: CallbackQuery) -> None:
    u = await one("SELECT sec_code FROM users WHERE user_id=?", (call.from_user.id,)) or {}
    await safe_edit(
        call,
        f"🛡 <b>Güvenlik & Dil</b>\n\n"
        f"🔐 Güvenlik kodun: <b>{esc(u.get('sec_code') or '-')}</b>\n"
        f"🆔 ID: <code>{call.from_user.id}</code>\n"
        f"🌐 Dil: 🇹🇷 Türkçe\n\n"
        f"⚠️ Bot size asla özel anahtar, şifre veya kod sormaz. Güvenlik kodunuzu yalnızca bu botta görürsünüz; "
        f"başkalarına vermeyin. Resmi iletişim için hizmet butonlarındaki <b>Adminle İletişime Geç</b> linkini kullanın.",
        ikb(home=True),
    )
    await call.answer()

# ── İletişim gerektiren hizmetler ──
SERVICES = {
    "anon": ("👀", "Anonim Takas", "Anonim takas işlemleri güvenlik nedeniyle yalnızca yetkili admin üzerinden yürütülür."),
    "tl": ("💶", "TL Çekim", "TL çekim talepleri IBAN doğrulaması ve manuel işlem gerektirir; admin ile iletişime geçmelisiniz."),
    "prem": ("⭐", "TG Premium", "Telegram Premium siparişleri admin tarafından hesabınıza tanımlanır; sipariş için admin ile görüşün."),
    "swap": ("⚡", "Anında Çevirim", "Anında çevirim işlemleri güncel kur ile admin tarafından yapılır."),
    "energy": ("🔋", "Enerji Kirala", "TRON enerji kiralama işlemi için admin ile iletişime geçmeniz gerekir."),
}

@user_r.callback_query(F.data.startswith("svc:"))
async def svc_cb(call: CallbackQuery) -> None:
    emo, title, desc = SERVICES.get(call.data.split(":")[1], ("ℹ️", "Hizmet", ""))
    await safe_edit(
        call,
        f"{emo} <b>{title}</b>\n\n{desc}\n\n"
        f"👇 Aşağıdaki butona dokunarak <b>doğrudan admine</b> ulaşabilirsiniz. "
        f"Hızlı işlem için ID'nizi paylaşın: <code>{call.from_user.id}</code>",
        ikb([("👤 Adminle İletişime Geç", await contact_url())], home=True),
    )
    await call.answer()

# ═══════════════════════════════════════════════════════════
#  ESCROW
# ═══════════════════════════════════════════════════════════

async def in_official_group(msg: Message) -> bool:
    gid = await get_group_id()
    if not is_group(msg):
        await msg.answer("⚠️ Bu komut sadece resmi grupta kullanılabilir.")
        return False
    if not gid:
        await msg.answer("⚠️ Resmi grup henüz ayarlanmamış. Admin grupta <code>/grupayarla</code> yazmalı.")
        return False
    if msg.chat.id != gid:
        await msg.answer("⚠️ Bu komut sadece resmi grupta kullanılabilir.")
        return False
    return True

async def format_deal_message(d: Dict) -> str:
    buyer, seller = await get_username(d["buyer_id"]), await get_username(d["seller_id"])
    return (
        f"🤝 <b>Ticaret işlem no:</b> {d['code']}\n"
        f"📤 Bu ticaret için {buyer} bakiyesi <b>{num(d['amount'])} {coin_display(d['coin'])}</b> azaltıldı.\n\n"
        f"📎 {seller} aşağıdaki anlaşma şartlarını yerine getirdiğinde "
        f"{buyer} tarafından yatırılan hakedişi alabilecektir:\n"
        f" {seller} şu işleri yapacak: <b>{esc(d['description'])}</b>\n\n"
        f"  ▪️ Onaylamak için <code>/ticaret onay {d['code']}</code>\n"
        f"  ▪️ İptal etmek için (sadece satıcı) <code>/ticaret iptal {d['code']}</code>\n\n"
        f"  ▪️ Bu anlaşmayı tekrar görüntülemek için <code>/ticaretlerim</code> veya "
        f"<code>/ticaret sorgula {d['code']}</code> komutlarını kullanabilirsiniz."
    )

async def release_deal(deal_id: int, from_status=("confirmed",)) -> Optional[Dict]:
    """Atomik: alıcı→satıcı ödeme. Çift ödemeyi engeller."""
    ph = ",".join("?" * len(from_status))
    if not await exec_count(f"UPDATE deals SET status='released' WHERE id=? AND status IN ({ph})", (deal_id, *from_status)):
        return None
    d = await one("SELECT * FROM deals WHERE id=?", (deal_id,))
    fee = round(d["amount"] * FEE_PERCENT / 100, 8)
    net = round(d["amount"] - fee, 8)
    await add_balance(d["seller_id"], d["coin"], net)
    await log_wallet_tx(d["buyer_id"], "escrow_fee", d["coin"], fee, note=f"Komisyon #{d['code']}")
    await log_wallet_tx(d["seller_id"], "escrow_out", d["coin"], net, counterpart=d["buyer_id"], note=f"Escrow #{d['code']}")
    return {**d, "fee": fee, "net": net}

async def refund_deal(deal_id: int, from_status=("confirmed",), note: str = "İptal") -> Optional[Dict]:
    ph = ",".join("?" * len(from_status))
    if not await exec_count(f"UPDATE deals SET status='cancelled' WHERE id=? AND status IN ({ph})", (deal_id, *from_status)):
        return None
    d = await one("SELECT * FROM deals WHERE id=?", (deal_id,))
    await add_balance(d["buyer_id"], d["coin"], d["amount"])
    await log_wallet_tx(d["buyer_id"], "escrow_refund", d["coin"], d["amount"], note=f"{note} #{d['code']}")
    return d

TIC_USAGE = (
    "❌ <b>Hatalı kullanım!</b>\n\n<code>/tic [miktar] [coin] @kullanici [açıklama]</code>\n<code>/ticaret [miktar] [coin] @kullanici [açıklama]</code>\n"
    "Desteklenen coinler: USDT, TRX, ETH\n\n<i>Örnek: /tic 24 USDT @kullanici sanal kart</i>"
)

@user_r.message(Command("tic"))
async def cmd_tic(msg: Message, bot: Bot) -> None:
    if not await in_official_group(msg):
        return
    uid, text = msg.from_user.id, msg.text or ""
    seller_id, seller_name, span = await resolve_target(msg, text)
    if span is None:
        await msg.answer(TIC_USAGE); return
    if seller_id is None:
        await msg.answer(f"❌ {esc(seller_name)} bulunamadı.\nKarşı tarafın bota özelden /start yazması gerekiyor.")
        return

    amount = coin = None
    desc_parts = []
    for m in re.finditer(r"\S+", text):
        if m.start() == 0 or (span[0] <= m.start() < span[1]):
            continue
        p = m.group()
        if amount is None:
            try:
                amount = float(p.replace(",", ".")); continue
            except ValueError:
                pass
        if coin is None and p.upper() in COINS:
            coin = normalize_coin(p); continue
        desc_parts.append(p)
    desc = " ".join(desc_parts).strip()

    if not (amount and amount > 0 and coin and desc):
        await msg.answer(TIC_USAGE); return
    if seller_id == uid:
        await msg.answer("❌ Kendinizle anlaşma yapamazsınız!"); return

    bal = await get_balance(uid, coin)
    if bal < amount:
        await msg.answer(
            f"❌ Yetersiz bakiye!\n\nGerekli: <b>{num(amount)} {coin_display(coin)}</b>\n"
            f"Mevcut: <b>{num(bal)} {coin_display(coin)}</b>\n\nBotta <b>Cüzdan → Yatır</b> ile bakiye yükleyebilirsiniz."
        )
        return
    if not await sub_balance(uid, coin, amount):
        await msg.answer("❌ Bakiye işlemi başarısız, tekrar deneyin."); return

    code = gen_code()
    dl = (datetime.now() + timedelta(hours=ADMIN_APPROVE_HOURS)).strftime("%Y-%m-%d %H:%M:%S")
    deal_id = await exe(
        "INSERT INTO deals(code,buyer_id,seller_id,creator_id,amount,coin,description,status,admin_deadline,chat_id) "
        "VALUES(?,?,?,?,?,?,?,?,?,?)",
        (code, uid, seller_id, uid, amount, coin, desc, "confirmed", dl, msg.chat.id),
    )
    await log_wallet_tx(uid, "escrow_in", coin, amount, note=f"Escrow #{code}")
    d = await one("SELECT * FROM deals WHERE id=?", (deal_id,))
    await msg.answer(await format_deal_message(d))

    try:
        await bot.send_message(
            seller_id,
            f"📢 <b>Yeni Escrow Anlaşması!</b>\n\nAlıcı: {await get_username(uid)}\n"
            f"Tutar: <b>{num(amount)} {coin_display(coin)}</b>\nKonu: <b>{esc(desc)}</b>\n"
            f"Kod: <code>{code}</code>\n\nİşi tamamlayınca alıcıya bildirin, onay versin.\n"
            f"Sorgula: <code>/ticaret sorgula {code}</code>",
        )
    except Exception:
        pass
    log.info("Escrow #%s: buyer=%s seller=%s %s %s", code, uid, seller_id, amount, coin)

@user_r.message(Command("ticaret"))
async def cmd_ticaret(msg: Message, command: CommandObject, bot: Bot) -> None:
    args = (command.args or "").split()
    if args and args[0].lower() not in ("onay", "iptal", "sorgula"):
        await cmd_tic(msg, bot)      # /ticaret 10 usdt @kullanici kart  →  /tic ile aynı
        return
    if len(args) < 2:
        await msg.answer(
            "❌ Kullanım:\n<code>/ticaret onay KOD</code>\n<code>/ticaret iptal KOD</code> (sadece satıcı)\n"
            "<code>/ticaret sorgula KOD</code>"
        )
        return
    await _handle_ticaret_sub(msg, bot, msg.from_user.id, args[0].lower(), args[1].upper())

async def _handle_ticaret_sub(msg: Message, bot: Bot, uid: int, sub: str, code: str) -> None:
    d = await one("SELECT * FROM deals WHERE code=?", (code,))
    if not d:
        await msg.answer(f"❌ <code>{esc(code)}</code> kodlu anlaşma bulunamadı."); return

    if sub == "sorgula":
        if uid not in (d["buyer_id"], d["seller_id"]) and not is_admin(uid):
            await msg.answer("❌ Bu anlaşmaya erişim yetkiniz yok."); return
        st = {"confirmed": "🔐 Devam ediyor", "released": "✅ Tamamlandı",
              "cancelled": "❌ İptal edildi", "disputed": "⚠️ Dispute"}.get(d["status"], d["status"])
        await msg.answer(await format_deal_message(d) + f"\n\n📊 <b>Durum:</b> {st}")
        return

    if d["status"] != "confirmed":
        await msg.answer(f"❌ Bu anlaşma zaten <b>{d['status']}</b> durumunda."); return

    if sub == "onay":
        allowed = uid == d["buyer_id"] or is_admin(uid)
        if not allowed and is_group(msg) and d.get("chat_id") == msg.chat.id:
            try:
                member = await bot.get_chat_member(msg.chat.id, uid)
                if member.status in ("administrator", "creator"):
                    dl = datetime.strptime(d["admin_deadline"], "%Y-%m-%d %H:%M:%S") if d.get("admin_deadline") else None
                    if dl and datetime.now() < dl:
                        hrs = int((dl - datetime.now()).total_seconds() / 3600)
                        await msg.answer(f"⏰ Grup yöneticileri <b>{hrs} saat</b> sonra onaylayabilir. Şu an sadece alıcı onaylayabilir.")
                        return
                    allowed = True
            except Exception:
                pass
        if not allowed:
            await msg.answer("❌ Sadece alıcı (veya süresi geçmişse grup yöneticisi) onaylayabilir."); return

        res = await release_deal(d["id"])
        if not res:
            await msg.answer("❌ Bu anlaşma zaten işlendi."); return
        buyer, seller, cd = await get_username(d["buyer_id"]), await get_username(d["seller_id"]), coin_display(d["coin"])
        await msg.answer(
            f"✅ <b>Anlaşma #{code} Onaylandı!</b>\n\n💰 {num(res['net'])} {cd} → {seller}\n"
            f"💸 Komisyon (%{FEE_PERCENT}): {num(res['fee'])} {cd}\n\n🤝 İşlem tamamlandı!"
        )
        try:
            await bot.send_message(d["seller_id"], f"🎉 <b>Hakediş Ödendi!</b>\n\nAnlaşma: <b>#{code}</b>\n"
                                   f"💰 Net: <b>{num(res['net'])} {cd}</b>\nBakiyenize eklendi.")
        except Exception: pass
        for aid in ADMIN_IDS:
            try:
                await bot.send_message(aid, f"✅ <b>Escrow #{code} tamamlandı</b>\nAlıcı: {buyer} | Satıcı: {seller}\n"
                                       f"Net: {num(res['net'])} {cd} | Komisyon: {num(res['fee'])}")
            except Exception: pass
        return

    if sub == "iptal":
        if uid != d["seller_id"]:
            await msg.answer("❌ Bu anlaşmayı sadece <b>satıcı</b> iptal edebilir."); return
        res = await refund_deal(d["id"], note="İptal")
        if not res:
            await msg.answer("❌ Bu anlaşma zaten işlendi."); return
        await msg.answer(f"❌ <b>Anlaşma #{code} İptal Edildi</b>\n\n"
                         f"💰 {num(d['amount'])} {coin_display(d['coin'])} → {await get_username(d['buyer_id'])} iade edildi.")
        try:
            await bot.send_message(d["buyer_id"], f"❌ <b>Anlaşma #{code} iptal edildi.</b>\nSatıcı tarafından iptal edildi, tutar bakiyenize iade edildi.")
        except Exception: pass

@user_r.message(Command("ticaretlerim"))
async def cmd_ticaretlerim(msg: Message) -> None:
    uid = msg.from_user.id
    deals = await many("SELECT * FROM deals WHERE buyer_id=? OR seller_id=? ORDER BY id DESC LIMIT 10", (uid, uid))
    if not deals:
        await msg.answer("📭 Henüz anlaşmanız yok."); return
    txt = f"📂 <b>Son {len(deals)} Anlaşma:</b>\n\n"
    for d in deals:
        role = "🛒 Alıcı" if d["buyer_id"] == uid else "🏪 Satıcı"
        txt += (f"{role} | <b>#{d['code']}</b>\n💰 {num(d['amount'])} {coin_display(d['coin'])} | "
                f"{STATUS_EMOJI.get(d['status'], '❓')} {d['status']}\n📦 {esc(d['description'])}\n"
                f"🕐 {d['created_at'][:16]}\n<code>/ticaret sorgula {d['code']}</code>\n\n")
    await msg.answer(txt)

# ═══════════════════════════════════════════════════════════
#  TEMİNAT SİSTEMİ  (/teminat  /aktif  /pasif  /tlist)
# ═══════════════════════════════════════════════════════════

async def build_tlist() -> Tuple[str, InlineKeyboardMarkup]:
    rows = await many(
        "SELECT c.*, u.username, u.full_name FROM collateral c LEFT JOIN users u ON u.user_id=c.user_id "
        "ORDER BY c.usd_value DESC LIMIT 50"
    )
    text = (
        "🛡 <b>TEMİNATLI KULLANICILAR</b>\n"
        f"━━━━━━━━━━━━━━━━━━\n"
        f"Aşağıdaki kullanıcılar {BRAND}'ta teminat bırakmıştır.\n\n"
        "🟢 <b>Yeşil</b> → Aktif: yönlendirme açık, kullanıcı işlem kabul ediyor\n"
        "🔴 <b>Kırmızı</b> → Pasif: yönlendirme kapalı, şu an işlem kabul etmiyor\n\n"
        "ℹ️ <b>Teminat bırakmak için:</b>\n"
        f"<code>/teminat [miktar] [USDT|TRX] [TÜR]</code> (min {MIN_COLLATERAL_USD:g}$)\n"
        "Botta bakiyesi olan kullanıcılar teminat bırakabilir; bakiyeden düşülür ve otomatik listeye eklenir.\n"
        "Teminatlılar <code>/aktif</code> ve <code>/pasif</code> komutlarıyla durumunu değiştirir, <code>/teminat 20</code> ile teminatını artırır."
    )
    if not rows:
        return text + "\n\n📭 <i>Henüz teminatlı kullanıcı yok.</i>", InlineKeyboardMarkup(inline_keyboard=[])
    kb = []
    for r in rows:
        uname = r.get("username") or ""
        label = f"@{uname}" if uname else (r.get("full_name") or str(r["user_id"]))
        btn_text = f"{'🟢' if r['active'] else '🔴'} {label} > {int(r['usd_value'])}$ | {r['kind']}"
        if r["active"] and uname:
            kb.append([InlineKeyboardButton(text=btn_text, url=f"https://t.me/{uname}")])
        else:
            kb.append([InlineKeyboardButton(text=btn_text, callback_data=f"tl_off:{r['user_id']}")])
    return text, InlineKeyboardMarkup(inline_keyboard=kb)

@user_r.callback_query(F.data.startswith("tl_off:"))
async def tl_off_cb(call: CallbackQuery) -> None:
    await call.answer("🔴 Bu kullanıcı şu an pasif, yönlendirme kapalı.", show_alert=True)

async def refresh_tlist(bot: Bot) -> None:
    ref = await cfg_get("tlist_msg")
    if not ref: return
    text, kb = await build_tlist()
    try:
        await bot.edit_message_text(text, chat_id=ref[0], message_id=ref[1], reply_markup=kb)
    except Exception:
        pass

@user_r.message(Command("tlist"))
async def cmd_tlist(msg: Message, bot: Bot) -> None:
    if not await in_official_group(msg):
        return
    try: await msg.delete()
    except Exception: pass
    old = await cfg_get("tlist_msg")
    if old:
        try: await bot.delete_message(old[0], old[1])
        except Exception: pass
    text, kb = await build_tlist()
    sent = await bot.send_message(msg.chat.id, text, reply_markup=kb)
    await cfg_set("tlist_msg", [sent.chat.id, sent.message_id])

async def _add_collateral(msg: Message, bot: Bot, uid: int, col: Dict, raw: str) -> None:
    try:
        amount = float(raw.replace(",", "."))
    except ValueError:
        await msg.answer("❌ Geçersiz miktar. Örnek: <code>/teminat 20</code>"); return
    if amount <= 0:
        await msg.answer("❌ Miktar 0'dan büyük olmalı."); return
    coin = col["coin"]
    cd = coin_display(coin)
    bal = await get_balance(uid, coin)
    if bal + 1e-12 < amount:
        await msg.answer(f"❌ Yetersiz bakiye. Teminatınız <b>{cd}</b> cinsinden; bakiyeniz: "
                         f"<b>{num(bal)} {cd}</b>"); return
    prices = await get_prices()
    price = 1.0 if coin == "USDT_TRC20" else prices.get(coin)
    if not price:
        await msg.answer("⚠️ Güncel fiyat alınamadı, biraz sonra tekrar deneyin."); return
    if not await sub_balance(uid, coin, amount):
        await msg.answer("❌ Bakiye işlemi başarısız, tekrar deneyin."); return
    add_usd = amount * price
    try:
        await exe("UPDATE collateral SET amount=amount+?, usd_value=usd_value+? WHERE user_id=?", (amount, add_usd, uid))
    except Exception:
        await add_balance(uid, coin, amount)
        await msg.answer("❌ Teminat güncellenemedi."); return
    await log_wallet_tx(uid, "collateral", coin, amount, note=f"Teminat ekleme {col['kind']}")
    new = await one("SELECT * FROM collateral WHERE user_id=?", (uid,))
    await msg.answer(
        f"✅ <b>Teminata Eklendi!</b>\n\n👤 {await get_username(uid)}\n"
        f"➕ Eklenen: {num(amount)} {cd} (≈ {add_usd:.2f}$)\n"
        f"🛡 Toplam teminat: <b>{num(new['amount'])} {cd}</b> (≈ {new['usd_value']:.2f}$)\n"
        f"🏷 Tür: <b>{new['kind']}</b>"
    )
    for aid in ADMIN_IDS:
        try:
            await bot.send_message(aid, f"🛡 <b>Teminat Artırıldı</b>\n\n👤 {await get_username(uid)} (<code>{uid}</code>)\n"
                                   f"➕ {num(amount)} {cd} → toplam {num(new['amount'])} {cd} (≈ {new['usd_value']:.2f}$)")
        except Exception: pass
    await announce(bot, f"{await get_username(uid)} {new['kind']} için {usd_fmt(col['usd_value'])}$ teminatına {usd_fmt(add_usd)}$ daha eklemiştir. "
                        f"Güncel Teminatı {usd_fmt(new['usd_value'])}$ olmuştur. Hayırlı olsun.")
    await refresh_tlist(bot)

@user_r.message(Command("teminat"))
async def cmd_teminat(msg: Message, command: CommandObject, bot: Bot) -> None:
    uid = msg.from_user.id
    usage = (f"🛡 <b>Teminat Bırak</b>\n\n<code>/teminat [miktar] [USDT|TRX] [TÜR]</code>\n"
             f"<i>Örnek: /teminat 1000 USDT SAHA</i>\n<i>Teminatınız varsa ekleme: /teminat 20 • çekim: /teminatcek 20 veya /teminatcek hepsi</i>\n\nMinimum: <b>{MIN_COLLATERAL_USD:g}$</b> değerinde. "
             f"Tutar bakiyenizden düşülür ve otomatik listeye eklenir.")
    args = (command.args or "").split()
    existing = await one("SELECT * FROM collateral WHERE user_id=?", (uid,))
    if existing and len(args) == 1:
        await _add_collateral(msg, bot, uid, existing, args[0]); return
    if len(args) < 3:
        if existing:
            await msg.answer("➕ <b>Teminata ekleme:</b> <code>/teminat 20</code>\n"
                             f"<i>Teminatınızla aynı birimde ({coin_display(existing['coin'])}) bakiyeniz olmalı.</i>")
        else:
            await msg.answer(usage)
        return
    try:
        amount = float(args[0].replace(",", "."))
    except ValueError:
        await msg.answer(usage); return
    coin = normalize_coin(args[1])
    kind = esc(" ".join(args[2:]).upper()[:20])
    if coin not in ("USDT_TRC20", "TRX") or amount <= 0:
        await msg.answer("❌ Teminat sadece <b>USDT</b> veya <b>TRX</b> ile bırakılabilir.\n\n" + usage); return
    if not msg.from_user.username:
        await msg.answer("❌ Listeye girebilmek için Telegram <b>kullanıcı adınız</b> (@...) olmalı."); return
    if await one("SELECT id FROM collateral WHERE user_id=?", (uid,)):
        await msg.answer("❌ Zaten teminatınız var. Değişiklik için admin ile iletişime geçin."); return

    prices = await get_prices()
    price = 1.0 if coin == "USDT_TRC20" else prices.get(coin)
    if not price:
        await msg.answer("⚠️ Güncel fiyat alınamadı, biraz sonra tekrar deneyin."); return
    usd = amount * price
    if usd + 1e-9 < MIN_COLLATERAL_USD:
        await msg.answer(f"❌ Minimum teminat <b>{MIN_COLLATERAL_USD:g}$</b>. Girdiğiniz tutar ≈ <b>{usd:.2f}$</b>.")
        return
    if not await sub_balance(uid, coin, amount):
        await msg.answer(f"❌ Yetersiz bakiye. Mevcut: <b>{num(await get_balance(uid, coin))} {coin_display(coin)}</b>"); return
    try:
        await exe("INSERT INTO collateral(user_id,coin,amount,usd_value,kind) VALUES(?,?,?,?,?)", (uid, coin, amount, usd, kind))
    except Exception:
        await add_balance(uid, coin, amount)
        await msg.answer("❌ Teminat kaydedilemedi."); return
    await log_wallet_tx(uid, "collateral", coin, amount, note=f"Teminat {kind}")

    await msg.answer(
        f"✅ <b>Teminat Bırakıldı!</b>\n\n👤 {await get_username(uid)}\n"
        f"💰 {num(amount)} {coin_display(coin)} (≈ {usd:.2f}$)\n🏷 Tür: <b>{kind}</b>\n"
        f"🟢 Durum: Aktif — listeye eklendi.\n\n<i>/pasif ile yönlendirmeyi kapatabilirsiniz.</i>"
    )
    for aid in ADMIN_IDS:
        try:
            await bot.send_message(aid, f"🛡 <b>Yeni Teminat</b>\n\n👤 {await get_username(uid)} (<code>{uid}</code>)\n"
                                   f"💰 {num(amount)} {coin_display(coin)} (≈ {usd:.2f}$)\n🏷 Tür: {kind}")
        except Exception: pass
    await announce(bot, f"{await get_username(uid)} {kind} için {usd_fmt(usd)}$ teminat bırakmıştır. Hayırlı olsun.")
    await refresh_tlist(bot)

async def _set_active(msg: Message, bot: Bot, active: int) -> None:
    uid = msg.from_user.id
    if not await one("SELECT id FROM collateral WHERE user_id=?", (uid,)):
        await msg.answer("❌ Bu komut sadece <b>teminatlı</b> kullanıcılar içindir. Teminat için /teminat"); return
    await exe("UPDATE collateral SET active=? WHERE user_id=?", (active, uid))
    await msg.answer("🟢 <b>Aktif</b> oldunuz — yönlendirme açık, buton yeşil." if active
                     else "🔴 <b>Pasif</b> oldunuz — yönlendirme kapalı, buton kırmızı.")
    if is_group(msg):
        try: await msg.delete()
        except Exception: pass
    await refresh_tlist(bot)

@user_r.message(Command("teminatcek", "teminatçek"))
async def cmd_teminatcek(msg: Message, command: CommandObject, bot: Bot) -> None:
    """Teminatlı üye teminatını kısmi (/teminatcek 20) veya tam (/teminatcek) çeker; tutar bakiyesine döner."""
    uid = msg.from_user.id
    col = await one("SELECT * FROM collateral WHERE user_id=?", (uid,))
    if not col:
        await msg.answer("❌ Teminatınız yok."); return
    cd = coin_display(col["coin"])
    granted = col.get("granted_amt") or 0
    withdrawable = max(0.0, col["amount"] - granted)      # admin'in verdiği kısım çekilemez
    busy = await one("SELECT COUNT(*) c FROM deals WHERE seller_id=? AND status IN ('confirmed','disputed')", (uid,))
    if busy and busy["c"]:
        await msg.answer(f"⛔ Devam eden <b>{busy['c']}</b> anlaşmanız var. Anlaşmalar bitmeden teminat çekilemez."); return
    arg = (command.args or "").strip().lower()
    help_txt = (f"🛡 Teminatınız: <b>{num(col['amount'])} {cd}</b> (≈ {col['usd_value']:.2f}$)\n"
                f"💸 Çekilebilir: <b>{num(withdrawable)} {cd}</b>\n\n"
                "<code>/teminatcek 20</code> — kısmi çekim\n<code>/teminatcek hepsi</code> — tam çekim (teminatlı listesinden çıkarsınız)")
    if not arg:
        await msg.answer(help_txt); return
    full = arg in ("hepsi", "tum", "tüm", "tümü", "tumu", "all", "full")
    if full:
        refund = withdrawable
        if not await exec_count("DELETE FROM collateral WHERE user_id=?", (uid,)):
            await msg.answer("❌ İşlem başarısız, tekrar deneyin."); return
        remaining = 0.0
    else:
        try:
            refund = float(arg.replace(",", "."))
        except ValueError:
            await msg.answer(help_txt); return
        if refund <= 0:
            await msg.answer("❌ Miktar 0'dan büyük olmalı."); return
        if refund > withdrawable + 1e-9:
            await msg.answer(f"❌ En fazla <b>{num(withdrawable)} {cd}</b> çekebilirsiniz."); return
        remaining = col["amount"] - refund
        new_usd = col["usd_value"] * remaining / col["amount"] if col["amount"] else 0
        if new_usd + 1e-9 < MIN_COLLATERAL_USD:
            await msg.answer(f"❌ Kısmi çekimden sonra teminatınız en az <b>{MIN_COLLATERAL_USD:g}$</b> kalmalı "
                             f"(kalacak: ≈ {new_usd:.2f}$).\nTamamını çekmek için: <code>/teminatcek hepsi</code>"); return
        if not await exec_count("UPDATE collateral SET amount=amount-?, usd_value=? WHERE user_id=? AND amount>=?",
                                (refund, new_usd, uid, refund)):
            await msg.answer("❌ İşlem başarısız, tekrar deneyin."); return
    if refund > 0:
        await add_balance(uid, col["coin"], refund)
        await log_wallet_tx(uid, "collateral_refund", col["coin"], refund, note="Teminat çekimi")
    if full:
        await msg.answer(f"✅ <b>Teminat tamamen çekildi</b>\n\n💰 Bakiyenize eklenen: <b>{num(refund)} {cd}</b>\n"
                         "👋 Teminatlı listesinden çıkarıldınız.")
    else:
        await msg.answer(f"✅ <b>Teminattan çekildi</b>\n\n💰 Bakiyenize eklenen: <b>{num(refund)} {cd}</b>\n"
                         f"🛡 Kalan teminat: <b>{num(remaining)} {cd}</b>")
    for aid in ADMIN_IDS:
        try:
            await bot.send_message(aid, f"🛡 <b>Teminat {'Tam' if full else 'Kısmi'} Çekim</b>\n\n👤 {await get_username(uid)} (<code>{uid}</code>)\n"
                                   f"💸 {num(refund)} {cd}" + ("" if full else f" • kalan {num(remaining)} {cd}"))
        except Exception: pass
    refund_usd = col["usd_value"] * refund / col["amount"] if col["amount"] else 0
    uname = await get_username(uid)
    if full:
        if refund_usd > 0:
            await announce(bot, f"{uname} {usd_fmt(refund_usd)}$ {col['kind']} Teminatı İade Edilmiştir.")
    else:
        await announce(bot, f"{uname} {col['kind']} faaliyeti için bıraktığı {usd_fmt(col['usd_value'])}$ teminatından {usd_fmt(refund_usd)}$ kısmi çekim yapmıştır. "
                            f"Güncel aktif teminatı {usd_fmt(new_usd)}$'dır.")
    await refresh_tlist(bot)

@user_r.message(Command("aktif"))
async def cmd_aktif(msg: Message, bot: Bot) -> None:
    await _set_active(msg, bot, 1)

@user_r.message(Command("pasif"))
async def cmd_pasif(msg: Message, bot: Bot) -> None:
    await _set_active(msg, bot, 0)

# ═══════════════════════════════════════════════════════════
#  /send  /gonder
# ═══════════════════════════════════════════════════════════

@user_r.message(Command("send", "gonder"))
async def cmd_send(msg: Message, bot: Bot) -> None:
    uid, text = msg.from_user.id, msg.text or ""
    target_id, target_name, span = await resolve_target(msg, text)
    amount = coin = None
    for m in re.finditer(r"\S+", text):
        if m.start() == 0 or (span and span[0] <= m.start() < span[1]):
            continue
        p = m.group()
        if amount is None:
            try:
                amount = float(p.replace(",", ".")); continue
            except ValueError:
                pass
        if coin is None and p.upper() in COINS:
            coin = normalize_coin(p)
    if span and target_id is None:
        await msg.answer(f"❌ {esc(target_name)} bulunamadı.\nKarşı tarafın bota /start yazması gerekiyor."); return
    if target_id and amount and amount > 0 and coin:
        if target_id == uid:
            await msg.answer("❌ Kendinize gönderemezsiniz!"); return
        if not await sub_balance(uid, coin, amount):
            await msg.answer(f"❌ Yetersiz bakiye. Mevcut: {num(await get_balance(uid, coin))} {coin_display(coin)}"); return
        await add_balance(target_id, coin, amount)
        await log_wallet_tx(uid, "send", coin, amount, counterpart=target_id)
        await log_wallet_tx(target_id, "receive", coin, amount, counterpart=uid)
        await msg.answer(f"✅ <b>Gönderim Başarılı!</b>\n\n➡️ {num(amount)} <b>{coin_display(coin)}</b>\nAlıcı: <b>{esc(target_name)}</b>")
        try:
            await bot.send_message(target_id, f"⬅️ <b>Kripto Aldınız!</b>\n\n{num(amount)} <b>{coin_display(coin)}</b>\n"
                                   f"Gönderen: <b>{await get_username(uid)}</b>")
        except Exception: pass
        return
    await msg.answer("➡️ <b>Kripto Gönder</b>\n\n<code>/send @kullanici miktar COIN</code>\n"
                     "<i>Örnek: /send @kullanici 10 TRX</i>\n\nDesteklenen: USDT, TRX, ETH")

# ═══════════════════════════════════════════════════════════
#  ADMİN PANELİ
# ═══════════════════════════════════════════════════════════

def admin_kb() -> InlineKeyboardMarkup:
    return ikb(
        [("📊 Anlaşmalar", "adm:deals"),      ("⚠️ Disputelar", "adm:disputes")],
        [("💸 Bekleyen Çekimler", "adm:wds"), ("🛡 Teminatlar", "adm:tem")],
        [("👛 Bakiyeler", "adm:wallets"),     ("👥 Kullanıcılar", "adm:users")],
        [("➕ Bakiye Yükle", "adm:add_bal"),  ("💸 Fon Gönder", "adm:send")],
        [("📢 Duyuru", "adm:broadcast"),      ("📈 İstatistik", "adm:stats")],
        [("🎞 GIF Ayarla", "adm:gif"),        ("⚙️ Ayarlar", "adm:settings")],
        [("😀 Emojiler", "adm:emojis")],
        home=True,
    )

ADMIN_HOME = (f"👑 <b>{BRAND} — Admin Paneli</b>\n\n"
              "💡 <b>Hızlı komutlar:</b>\n"
              "<code>/addbal @kullanici miktar coin</code>\n"
              "<code>/teminatver @kullanici miktar USDT TÜR</code> — kullanıcıyı teminatlı ekle\n"
              "<code>/teminatsil ID miktar [iade]</code> — kısmi teminat sil\n"
              "<code>/ban ID</code> · <code>/unban ID</code> — yasakla / yasağı kaldır\n"
              "<code>/grupayarla</code> — (resmi grupta) /tic ve /tlist grubunu ayarlar")

@admin_r.message(Command("admin"))
async def admin_cmd(msg: Message, state: FSMContext) -> None:
    if not is_admin(msg.from_user.id):
        await msg.answer("🚫 Yetkisiz!"); return
    await state.clear()
    await msg.answer(ADMIN_HOME, reply_markup=admin_kb())

@admin_r.message(Command("grupayarla"))
async def cmd_grupayarla(msg: Message) -> None:
    if not is_admin(msg.from_user.id): return
    if not is_group(msg):
        await msg.answer("⚠️ Bu komutu resmi grupta yazın."); return
    await cfg_set("group_id", msg.chat.id)
    await msg.answer(f"✅ Resmi grup ayarlandı: <code>{msg.chat.id}</code>\n/tic ve /tlist artık sadece burada çalışır.")

@admin_r.callback_query(F.data == "adm:home")
async def admin_home_cb(call: CallbackQuery, state: FSMContext) -> None:
    if not is_admin(call.from_user.id):
        await call.answer("🚫", show_alert=True); return
    await state.clear()
    await safe_edit(call, ADMIN_HOME, admin_kb())
    await call.answer()

def back_admin() -> InlineKeyboardMarkup:
    return ikb([("⬅️ Admin Panel", "adm:home")])

async def settings_content() -> Tuple[str, InlineKeyboardMarkup]:
    gid = await get_group_id()
    gif = await cfg_get("gif")
    txt = (
        "⚙️ <b>Bot Ayarları</b>\n\n"
        f"👥 Resmi grup ID: <code>{gid or 'ayarlı değil'}</code>\n"
        f"👤 İletişim admini: @{str(await cfg_get('contact_admin', CONTACT_ADMIN)).lstrip('@')}\n"
        f"💬 Topluluk linki: {await community_link() or 'ayarlı değil'}\n"
        f"🎞 Ana menü GIF: {'✅ ayarlı' if gif else '❌ yok'}\n"
        f"📢 Teminat kanalı: <code>{await get_teminat_channel() or 'ayarlı değil'}</code>\n"
        f"💾 Yedek grubu: <code>{await get_backup_group() or 'ayarlı değil'}</code> "
        f"(her {BACKUP_EVERY_SEC // 60} dk)"
    )
    kb = ikb(
        [("👥 Grup ID", "adm_set:group_id"), ("👤 İletişim Admini", "adm_set:contact_admin")],
        [("💬 Topluluk Linki", "adm_set:community_link")],
        [("📢 Teminat Kanalı", "adm_set:teminat_channel_id")],
        [("💾 Yedek Grubu", "adm_set:backup_group_id"), ("📥 Yedek Yükle", "adm:restore")],
        [("💾 Şimdi Yedekle", "adm:backup_now")],
        [("🎞 GIF Ayarla", "adm:gif"), ("🗑 GIF Kaldır", "adm:gif_del")],
        [("⬅️ Admin Panel", "adm:home")],
    )
    return txt, kb

# ── Emoji paneli ──
async def emoji_panel() -> Tuple[str, InlineKeyboardMarkup]:
    saved = await cfg_get("custom_emojis", {})
    saved = saved if isinstance(saved, dict) else {}
    lines = []
    for k in EMOJI_KEYS:
        src = "panel" if saved.get(k) else "kod"
        lines.append(f"{FALLBACK_EMOJI[k]} <b>{k}</b> — {EMOJI_LABELS[k]}\n    <code>{EMOJI_IDS.get(k) or '-'}</code> <i>({src})</i>")
    txt = (
        "😀 <b>Özel Emoji Ayarları</b>\n\n" + "\n".join(lines) +
        "\n\n👇 Değiştirmek istediğiniz emojiye dokunun, sonra yeni <b>Premium emojiyi</b> bu sohbete gönderin. "
        "Bot ID'yi kendisi okur.\n"
        f"🔘 Buton ikonları: <b>{'açık' if ICONS_ON else 'kapalı'}</b>\n"
        f"➕ Eklenen ekstra emoji: <b>{len(EXTRA_EMOJIS)}</b>"
    )
    btns = [(f"{FALLBACK_EMOJI[k]} {k}", f"adm_emo:{k}") for k in EMOJI_KEYS]
    rows = [btns[i:i + 2] for i in range(0, len(btns), 2)]
    rows += [
        [("📦 Toplu Ayarla", "adm_emo_bulk")],
        [(f"🔘 Buton ikonları: {'kapat' if ICONS_ON else 'aç'}", "adm_emo_icons")],
        [("➕ Başka Emoji Ekle", "adm_emo_add"), ("🗑 Eklenenleri Sil", "adm_emo_extra_clear")],
        [("♻️ Koddaki ID'lere Dön", "adm_emo_reset")],
        [("⬅️ Admin Panel", "adm:home")],
    ]
    return txt, ikb(*rows)

def _custom_ids_from(msg: Message) -> List[str]:
    ents = sorted((e for e in (msg.entities or []) if e.type == "custom_emoji" and e.custom_emoji_id),
                  key=lambda e: e.offset)
    return [e.custom_emoji_id for e in ents]

async def _save_emojis(updates: Dict[str, Optional[str]]) -> None:
    saved = await cfg_get("custom_emojis", {})
    saved = dict(saved) if isinstance(saved, dict) else {}
    for k, v in updates.items():
        if v:
            saved[k] = v
        else:
            saved.pop(k, None)
    await cfg_set("custom_emojis", saved)
    await load_emojis()

@admin_r.callback_query(F.data.startswith("adm:"))
async def admin_cb(call: CallbackQuery, state: FSMContext, bot: Bot) -> None:
    if not is_admin(call.from_user.id):
        await call.answer("🚫", show_alert=True); return
    action = call.data.split(":")[1]

    if action == "emojis":
        await state.clear()
        t, k = await emoji_panel()
        await safe_edit(call, t, k)

    elif action == "settings":
        t, k = await settings_content()
        await safe_edit(call, t, k)

    elif action == "gif":
        await state.set_state(AdminFSM.gif)
        await call.message.answer("🎞 <b>Ana menü GIF'i</b>\n\nYeni <b>GIF / animasyon / kısa video</b> gönderin.\n<i>Vazgeçmek için: iptal</i>")

    elif action == "backup_now":
        ok = await do_backup(bot, manual=True)
        await call.message.answer("✅ Yedek gruba gönderildi." if ok else "❌ Yedek gönderilemedi. Yedek grubu ayarlı mı, bot grupta mı kontrol edin.")

    elif action == "restore":
        await state.set_state(AdminFSM.restore)
        await call.message.answer("📥 <b>Yedek yükle</b>\n\nGruptaki <code>.db</code> yedek dosyasını buraya gönderin. "
                                  "Mevcut veritabanının üzerine yazılır!\n<i>Vazgeçmek için: iptal</i>")

    elif action == "gif_del":
        await cfg_del("gif")
        await call.message.answer("🗑 GIF kaldırıldı. Ana menü sadece metin gösterecek.")

    elif action == "wallets":
        rows = await many("SELECT coin, SUM(amount) total FROM balances GROUP BY coin")
        if not rows:
            await call.message.answer("Kullanıcı bakiyesi yok.")
        else:
            txt = "👛 <b>Toplam Kullanıcı Bakiyeleri</b>\n\n"
            for r in rows:
                txt += f"{COIN_EMOJI.get(r['coin'], '💰')} {coin_display(r['coin'])}: <b>{num(r['total'])}</b>\n"
            await call.message.answer(txt)

    elif action == "deals":
        await call.message.answer("📊 <b>Filtre:</b>", reply_markup=ikb(
            [("🔐 Devam Eden", "adm_dl:confirmed"), ("✅ Tamamlandı", "adm_dl:released")],
            [("❌ İptal", "adm_dl:cancelled"), ("⚠️ Dispute", "adm_dl:disputed")],
            [("📋 Tümü", "adm_dl:all")]))

    elif action == "disputes":
        deals = await many("SELECT * FROM deals WHERE status='disputed' ORDER BY id DESC")
        if not deals: await call.message.answer("✅ Dispute yok.")
        for d in deals:
            await call.message.answer(
                f"⚠️ <b>Dispute #{d['code']}</b>\nAlıcı: {await get_username(d['buyer_id'])} | Satıcı: {await get_username(d['seller_id'])}\n"
                f"💰 {num(d['amount'])} {coin_display(d['coin'])}\n📦 {esc(d['description'])}",
                reply_markup=ikb([("✅ Alıcı Haklı (İade)", f"adm_dis_buyer:{d['id']}")],
                                 [("✅ Satıcı Haklı (Öde)", f"adm_dis_seller:{d['id']}")]))

    elif action == "wds":
        wds = await many("SELECT * FROM withdrawals WHERE status='pending' ORDER BY id")
        if not wds: await call.message.answer("✅ Bekleyen çekim yok.")
        for w in wds:
            await call.message.answer(
                f"🚨 <b>Çekim #{w['id']}</b>\n👤 {await get_username(w['user_id'])} (<code>{w['user_id']}</code>)\n"
                f"💰 {num(w['amount'])} {coin_display(w['coin'])} → net <b>{num(w['net'])}</b>\n"
                f"📬 <code>{w['address']}</code>",
                reply_markup=ikb([("✅ Onayla", f"wdadm_ok:{w['id']}"), ("❌ Reddet", f"wdadm_no:{w['id']}")]))

    elif action == "tem":
        rows = await many("SELECT * FROM collateral ORDER BY usd_value DESC")
        if not rows: await call.message.answer("🛡 Teminat yok.")
        for r in rows:
            await call.message.answer(
                f"🛡 {await get_username(r['user_id'])} (<code>{r['user_id']}</code>)\n"
                f"💰 {num(r['amount'])} {coin_display(r['coin'])} (≈ {r['usd_value']:.2f}$) | {r['kind']} | "
                f"{'🟢 aktif' if r['active'] else '🔴 pasif'}",
                reply_markup=ikb([("↩️ Teminatı İade Et", f"adm_tem_iade:{r['user_id']}")]))

    elif action == "stats":
        c = lambda q: one(q)
        total, rel = await c("SELECT COUNT(*) c FROM deals"), await c("SELECT COUNT(*) c FROM deals WHERE status='released'")
        pend, dis = await c("SELECT COUNT(*) c FROM deals WHERE status='confirmed'"), await c("SELECT COUNT(*) c FROM deals WHERE status='disputed'")
        users, txc = await c("SELECT COUNT(*) c FROM users"), await c("SELECT COUNT(*) c FROM wallet_tx")
        wdp, tem = await c("SELECT COUNT(*) c FROM withdrawals WHERE status='pending'"), await c("SELECT COUNT(*) c FROM collateral")
        fees = await many("SELECT coin, SUM(amount) s FROM wallet_tx WHERE type='escrow_fee' GROUP BY coin")
        fee_txt = ", ".join(f"{num(f['s'])} {coin_display(f['coin'])}" for f in fees) or "0"
        await call.message.answer(
            f"📈 <b>İstatistikler</b>\n\n👥 Kullanıcı: {users['c']}\n📋 Anlaşma: {total['c']}\n"
            f"🔐 Devam: {pend['c']} | ✅ Biten: {rel['c']} | ⚠️ Dispute: {dis['c']}\n"
            f"💸 Bekleyen çekim: {wdp['c']}\n🛡 Teminatlı: {tem['c']}\n"
            f"💰 Escrow komisyonu: {fee_txt}\n🔄 Cüzdan işlemi: {txc['c']}")

    elif action == "broadcast":
        await state.set_state(AdminFSM.broadcast)
        await call.message.answer("📢 Duyuru mesajını yazın:")

    elif action == "users":
        users = await many("SELECT * FROM users ORDER BY created_at DESC LIMIT 20")
        txt, btns = "👥 <b>Son 20 Kullanıcı</b>\n\n", []
        for u in users:
            txt += f"{'🚫' if u['is_banned'] else '✅'} {esc(u['full_name'] or 'İsimsiz')} | <code>{u['user_id']}</code>\n"
            btns.append([(f"🔓 {u['user_id']}", f"adm_unban:{u['user_id']}")] if u["is_banned"]
                        else [(f"🚫 {u['user_id']}", f"adm_ban:{u['user_id']}")])
        await call.message.answer(txt, reply_markup=ikb(*btns) if btns else None)

    elif action == "send":
        await state.set_state(AdminFSM.send_to)
        await call.message.answer("💸 Hedef adres:")

    elif action == "add_bal":
        await state.set_state(AdminFSM.add_bal_uid)
        await call.message.answer("➕ <b>Bakiye Yükle</b>\n\nKullanıcının <b>Telegram ID</b>'sini veya <b>@kullanıcıadı</b>'nı girin:")

    await call.answer()

# ── Emoji ayar handler'ları ──
@admin_r.callback_query(F.data.startswith("adm_emo:"))
async def adm_emo_pick(call: CallbackQuery, state: FSMContext) -> None:
    if not is_admin(call.from_user.id): await call.answer("🚫", show_alert=True); return
    key = call.data.split(":")[1]
    if key not in FALLBACK_EMOJI:
        await call.answer("Geçersiz anahtar", show_alert=True); return
    await state.set_state(AdminFSM.emoji)
    await state.update_data(key=key)
    await call.message.answer(
        f"😀 <b>{key}</b> ({EMOJI_LABELS[key]}) için yeni emojiyi gönderin.\n\n"
        "• <b>Premium (özel) emoji</b> gönderin — bot ID'yi otomatik alır\n"
        "• veya sadece ID (sayı) yazın\n"
        "• <code>sıfırla</code> → koddaki ID'ye döner\n"
        "• <code>iptal</code> → vazgeç"
    )
    await call.answer()

@admin_r.message(StateFilter(AdminFSM.emoji), F.text)
async def adm_emo_value(msg: Message, state: FSMContext) -> None:
    if not is_admin(msg.from_user.id): return
    key = (await state.get_data()).get("key")
    text = msg.text.strip()
    low = text.lower()
    if low == "iptal":
        await state.clear(); await msg.answer("❌ İptal."); return
    if low in ("sıfırla", "sifirla"):
        new = None
    else:
        ids = _custom_ids_from(msg)
        if ids:
            new = ids[0]
        elif re.fullmatch(r"\d{10,25}", text):
            new = text
        else:
            await msg.answer("❌ Özel emoji bulunamadı. Bir <b>Premium emoji</b> gönderin veya ID yazın.\n<i>Vazgeçmek için: iptal</i>")
            return
    await _save_emojis({key: new})
    await state.clear()
    t, k = await emoji_panel()
    await msg.answer(("♻️ Sıfırlandı." if new is None else f"✅ <b>{key}</b> kaydedildi: <code>{new}</code>") + "\n\n" + t, reply_markup=k)

@admin_r.callback_query(F.data == "adm_emo_bulk")
async def adm_emo_bulk(call: CallbackQuery, state: FSMContext) -> None:
    if not is_admin(call.from_user.id): await call.answer("🚫", show_alert=True); return
    await state.set_state(AdminFSM.emoji_bulk)
    order = "\n".join(f"{i}. {FALLBACK_EMOJI[k]} {k} — {EMOJI_LABELS[k]}" for i, k in enumerate(EMOJI_KEYS, 1))
    await call.message.answer(
        "📦 <b>Toplu Ayarla</b>\n\nTek mesajda, aşağıdaki <b>sırayla</b> Premium emojileri gönderin "
        "(aralarında boşluk olabilir):\n\n" + order + "\n\n<i>Eksik gönderirseniz yalnızca baştan o kadarı güncellenir. Vazgeçmek için: iptal</i>"
    )
    await call.answer()

@admin_r.message(StateFilter(AdminFSM.emoji_bulk), F.text)
async def adm_emo_bulk_value(msg: Message, state: FSMContext) -> None:
    if not is_admin(msg.from_user.id): return
    if msg.text.strip().lower() == "iptal":
        await state.clear(); await msg.answer("❌ İptal."); return
    ids = _custom_ids_from(msg)
    if not ids:
        await msg.answer("❌ Özel emoji bulunamadı. Premium emojileri gönderin veya <b>iptal</b> yazın."); return
    upd = {k: i for k, i in zip(EMOJI_KEYS, ids)}
    await _save_emojis(upd)
    await state.clear()
    t, k = await emoji_panel()
    await msg.answer(f"✅ <b>{len(upd)}</b> emoji kaydedildi.\n\n" + t, reply_markup=k)

@admin_r.callback_query(F.data == "adm_emo_icons")
async def adm_emo_icons(call: CallbackQuery) -> None:
    if not is_admin(call.from_user.id): await call.answer("🚫", show_alert=True); return
    await cfg_set("btn_icons", not ICONS_ON)
    await load_emojis()
    t, k = await emoji_panel()
    await safe_edit(call, t, k)
    await call.answer("Buton ikonları: " + ("açık" if ICONS_ON else "kapalı"))

@admin_r.callback_query(F.data == "adm_emo_reset")
async def adm_emo_reset(call: CallbackQuery) -> None:
    if not is_admin(call.from_user.id): await call.answer("🚫", show_alert=True); return
    await cfg_del("custom_emojis")
    await load_emojis()
    t, k = await emoji_panel()
    await safe_edit(call, t, k)
    await call.answer("♻️ Koddaki ID'lere dönüldü")

# ── Ekstra emoji (herhangi bir düz emoji → özel emoji) ──
def _parse_emoji_pairs(msg: Message) -> List[Tuple[str, str]]:
    """'🏠 [özel] 📥 [özel]' biçimindeki mesajdan (düz emoji, custom_emoji_id) çiftlerini çıkarır."""
    text = msg.text or ""
    raw = text.encode("utf-16-le")          # Telegram offset'leri UTF-16 birimidir
    ents = sorted((e for e in (msg.entities or []) if e.type == "custom_emoji" and e.custom_emoji_id),
                  key=lambda e: e.offset)
    pairs, pos = [], 0
    for e in ents:
        seg = raw[pos * 2:e.offset * 2].decode("utf-16-le", errors="ignore").replace("\ufe0f", "").strip()
        pos = e.offset + e.length
        tok = seg.split()[-1] if seg.split() else ""
        if tok and len(tok) <= 8 and not tok.isalnum():
            pairs.append((tok, e.custom_emoji_id))
    return pairs

@admin_r.callback_query(F.data == "adm_emo_add")
async def adm_emo_add(call: CallbackQuery, state: FSMContext) -> None:
    if not is_admin(call.from_user.id): await call.answer("🚫", show_alert=True); return
    await state.set_state(AdminFSM.emoji_add)
    await call.message.answer(
        "➕ <b>Başka Emoji Ekle</b>\n\n"
        "Önce <b>normal emojiyi</b>, hemen arkasından onun yerine kullanılacak <b>Premium emojiyi</b> yazın. "
        "Tek mesajda birden fazla çift gönderebilirsiniz.\n\n"
        "Örnek: <code>🏠 [premium] 📥 [premium] 📤 [premium]</code>\n\n"
        "Butonlarda kullanılan emojiler: 🏠 💵 📥 📤 👀 💶 ⭐ 📊 🔋 👑 💬 ⬅️ 🔐 🤝 👤 👥 📢 📈 🎞 ⚙️ 🟢 🔴\n"
        "<i>Vazgeçmek için: iptal</i>"
    )
    await call.answer()

@admin_r.message(StateFilter(AdminFSM.emoji_add), F.text)
async def adm_emo_add_value(msg: Message, state: FSMContext) -> None:
    if not is_admin(msg.from_user.id): return
    if msg.text.strip().lower() == "iptal":
        await state.clear(); await msg.answer("❌ İptal."); return
    pairs = _parse_emoji_pairs(msg)
    if not pairs:
        await msg.answer("❌ Çift bulunamadı. Biçim: <code>🏠 [premium emoji]</code> — normal emoji, hemen ardından premium emoji.\n"
                         "<i>Vazgeçmek için: iptal</i>")
        return
    saved = await cfg_get("extra_emojis", {})
    saved = dict(saved) if isinstance(saved, dict) else {}
    for plain, eid in pairs:
        saved[plain] = eid
    await cfg_set("extra_emojis", saved)
    await load_emojis()
    await state.clear()
    t, k = await emoji_panel()
    await msg.answer(f"✅ <b>{len(pairs)}</b> emoji eklendi: " + " ".join(p for p, _ in pairs) + "\n\n" + t, reply_markup=k)

@admin_r.callback_query(F.data == "adm_emo_extra_clear")
async def adm_emo_extra_clear(call: CallbackQuery) -> None:
    if not is_admin(call.from_user.id): await call.answer("🚫", show_alert=True); return
    await cfg_del("extra_emojis")
    await load_emojis()
    t, k = await emoji_panel()
    await safe_edit(call, t, k)
    await call.answer("🗑 Eklenenler silindi")

# ── Ayar değiştirme ──
SET_PROMPTS = {
    "group_id": "👥 Resmi grup ID'sini yazın (veya grupta /grupayarla kullanın):",
    "contact_admin": "👤 İletişim admini kullanıcı adını yazın (örn: AhpabDestek):",
    "community_link": "💬 Topluluk grup linkini yazın (https://t.me/...):",
    "teminat_channel_id": "📢 Teminat duyurularının gideceği kanal ID'sini yazın (örn: -1001234567890). Bot kanalda yönetici olmalı:",
    "backup_group_id": "💾 Yedeklerin gönderileceği grup ID'sini yazın (örn: -1001234567890). Bot grupta olmalı ve mesaj atma/sabitleme yetkisi olmalı:",
}

@admin_r.callback_query(F.data.startswith("adm_set:"))
async def adm_set_cb(call: CallbackQuery, state: FSMContext) -> None:
    if not is_admin(call.from_user.id): await call.answer("🚫", show_alert=True); return
    key = call.data.split(":")[1]
    await state.set_state(AdminFSM.set_value)
    await state.update_data(key=key)
    await call.message.answer(SET_PROMPTS[key] + "\n<i>Vazgeçmek için: iptal</i>")
    await call.answer()

@admin_r.message(StateFilter(AdminFSM.set_value), F.text)
async def adm_set_value(msg: Message, state: FSMContext) -> None:
    if not is_admin(msg.from_user.id): return
    key, val = (await state.get_data())["key"], msg.text.strip()
    if val.lower() == "iptal":
        await state.clear(); await msg.answer("❌ İptal."); return
    try:
        if key in ("group_id", "backup_group_id", "teminat_channel_id"): val = int(val)
        elif key == "contact_admin": val = val.lstrip("@").replace("https://t.me/", "")
        elif key == "community_link":
            if not val.startswith("http"): raise ValueError
    except ValueError:
        await msg.answer("❌ Geçersiz değer, tekrar deneyin:"); return
    await cfg_set(key, val)
    await state.clear()
    t, k = await settings_content()
    await msg.answer("✅ Kaydedildi.\n\n" + t, reply_markup=k)

@admin_r.message(StateFilter(AdminFSM.gif), F.animation | F.video | F.document)
async def adm_gif_receive(msg: Message, state: FSMContext, bot: Bot) -> None:
    if not is_admin(msg.from_user.id): return
    if msg.animation:   data = {"id": msg.animation.file_id, "type": "animation"}
    elif msg.video:     data = {"id": msg.video.file_id, "type": "video"}
    else:               data = {"id": msg.document.file_id, "type": "animation"}
    await cfg_set("gif", data)
    await state.clear()
    await msg.answer("✅ <b>GIF kaydedildi!</b> Ana menü önizlemesi:")
    await send_main(bot, msg.chat.id, msg.from_user.id)

@admin_r.message(StateFilter(AdminFSM.gif), F.text)
async def adm_gif_text(msg: Message, state: FSMContext) -> None:
    if not is_admin(msg.from_user.id): return
    if msg.text.strip().lower() == "iptal":
        await state.clear(); await msg.answer("❌ İptal.")
    else:
        await msg.answer("❌ Lütfen bir GIF/animasyon/video gönderin ya da <b>iptal</b> yazın.")

# ── Anlaşma yönetimi ──
@admin_r.callback_query(F.data.startswith("adm_dl:"))
async def adm_deal_list(call: CallbackQuery) -> None:
    if not is_admin(call.from_user.id): await call.answer("🚫", show_alert=True); return
    status = call.data.split(":")[1]
    deals = await many("SELECT * FROM deals ORDER BY id DESC LIMIT 15") if status == "all" \
        else await many("SELECT * FROM deals WHERE status=? ORDER BY id DESC LIMIT 15", (status,))
    if not deals: await call.message.answer("📭 Yok.")
    for d in deals:
        await call.message.answer(
            f"{STATUS_EMOJI.get(d['status'], '❓')} <b>#{d['code']}</b>\n"
            f"Alıcı: {await get_username(d['buyer_id'])} | Satıcı: {await get_username(d['seller_id'])}\n"
            f"💰 {num(d['amount'])} {coin_display(d['coin'])}\n📦 {esc(d['description'])}\n🕐 {d['created_at'][:16]}",
            reply_markup=ikb([("🔧 Yönet", f"adm_mgmt:{d['id']}")]))
    await call.answer()

@admin_r.callback_query(F.data.startswith("adm_mgmt:"))
async def adm_mgmt(call: CallbackQuery) -> None:
    if not is_admin(call.from_user.id): await call.answer("🚫", show_alert=True); return
    did = int(call.data.split(":")[1])
    d = await one("SELECT * FROM deals WHERE id=?", (did,))
    if not d: await call.answer("Yok", show_alert=True); return
    btns = []
    if d["status"] == "confirmed":
        btns = [[("✅ Zorla Onayla (Satıcıya öde)", f"adm_force_ok:{did}")],
                [("❌ İptal Et (Alıcıya iade)", f"adm_force_cancel:{did}")],
                [("⚠️ Dispute Aç", f"adm_force_dispute:{did}")]]
    await call.message.answer(
        f"🔧 <b>Yönet #{d['code']}</b>\nAlıcı: {await get_username(d['buyer_id'])} | Satıcı: {await get_username(d['seller_id'])}\n"
        f"💰 {num(d['amount'])} {coin_display(d['coin'])} | {d['status']}",
        reply_markup=ikb(*btns) if btns else None)
    await call.answer()

@admin_r.callback_query(F.data.startswith("adm_force_ok:"))
async def adm_force_ok(call: CallbackQuery, bot: Bot) -> None:
    if not is_admin(call.from_user.id): await call.answer("🚫", show_alert=True); return
    res = await release_deal(int(call.data.split(":")[1]), ("confirmed", "disputed"))
    if not res: await call.answer("Zaten işlenmiş.", show_alert=True); return
    cd = coin_display(res["coin"])
    try: await call.message.edit_text(f"✅ #{res['code']} onaylandı. {num(res['net'])} {cd} satıcıya eklendi.")
    except Exception: pass
    try: await bot.send_message(res["seller_id"], f"🎉 <b>Hakediş Ödendi (Admin Onayı)!</b>\n\nAnlaşma: #{res['code']}\n💰 {num(res['net'])} {cd}")
    except Exception: pass
    try: await bot.send_message(res["buyer_id"], f"✅ Anlaşma #{res['code']} admin tarafından onaylandı.")
    except Exception: pass
    await call.answer()

@admin_r.callback_query(F.data.startswith("adm_force_cancel:"))
async def adm_force_cancel(call: CallbackQuery, bot: Bot) -> None:
    if not is_admin(call.from_user.id): await call.answer("🚫", show_alert=True); return
    d = await refund_deal(int(call.data.split(":")[1]), ("confirmed", "disputed"), "Admin iptal")
    if not d: await call.answer("Zaten işlenmiş.", show_alert=True); return
    try: await call.message.edit_text(f"❌ #{d['code']} iptal. {num(d['amount'])} {coin_display(d['coin'])} alıcıya iade.")
    except Exception: pass
    for u in (d["buyer_id"], d["seller_id"]):
        try: await bot.send_message(u, f"❌ Anlaşma #{d['code']} admin tarafından iptal edildi.")
        except Exception: pass
    await call.answer()

@admin_r.callback_query(F.data.startswith("adm_force_dispute:"))
async def adm_force_dispute(call: CallbackQuery) -> None:
    if not is_admin(call.from_user.id): await call.answer("🚫", show_alert=True); return
    await exec_count("UPDATE deals SET status='disputed' WHERE id=? AND status='confirmed'", (int(call.data.split(":")[1]),))
    try: await call.message.edit_text("⚠️ Dispute işaretlendi.")
    except Exception: pass
    await call.answer()

@admin_r.callback_query(F.data.startswith("adm_dis_buyer:"))
async def adm_dis_buyer(call: CallbackQuery, bot: Bot) -> None:
    if not is_admin(call.from_user.id): await call.answer("🚫", show_alert=True); return
    d = await refund_deal(int(call.data.split(":")[1]), ("disputed",), "Dispute iade")
    if not d: await call.answer("Zaten işlenmiş.", show_alert=True); return
    try: await bot.send_message(d["buyer_id"], f"✅ Dispute: Haklı bulundunuz. #{d['code']} iade edildi.")
    except Exception: pass
    try: await bot.send_message(d["seller_id"], f"⚠️ Dispute: Alıcı haklı bulundu. #{d['code']}")
    except Exception: pass
    try: await call.message.edit_text("✅ Alıcı lehine çözüldü.")
    except Exception: pass
    await call.answer()

@admin_r.callback_query(F.data.startswith("adm_dis_seller:"))
async def adm_dis_seller(call: CallbackQuery, bot: Bot) -> None:
    if not is_admin(call.from_user.id): await call.answer("🚫", show_alert=True); return
    res = await release_deal(int(call.data.split(":")[1]), ("disputed",))
    if not res: await call.answer("Zaten işlenmiş.", show_alert=True); return
    try: await bot.send_message(res["seller_id"], f"✅ Dispute: Haklı bulundunuz! {num(res['net'])} {coin_display(res['coin'])} bakiyenize eklendi.")
    except Exception: pass
    try: await bot.send_message(res["buyer_id"], f"⚠️ Dispute: Satıcı haklı bulundu. #{res['code']}")
    except Exception: pass
    try: await call.message.edit_text("✅ Satıcı lehine çözüldü.")
    except Exception: pass
    await call.answer()

# ── Çekim onay / red ──
@admin_r.callback_query(F.data.startswith("wdadm_ok:"))
async def wdadm_ok(call: CallbackQuery, bot: Bot) -> None:
    if not is_admin(call.from_user.id): await call.answer("🚫", show_alert=True); return
    wid = int(call.data.split(":")[1])
    if not await exec_count("UPDATE withdrawals SET status='processing' WHERE id=? AND status='pending'", (wid,)):
        await call.answer("Bu talep zaten işlenmiş.", show_alert=True); return
    w = await one("SELECT * FROM withdrawals WHERE id=?", (wid,))
    await call.answer("⏳ Gönderiliyor...")
    try: await call.message.edit_text(f"⏳ <b>Çekim #{wid}</b> gönderiliyor... ({num(w['net'])} {coin_display(w['coin'])})")
    except Exception: pass

    tx = await master_send(w["coin"], w["address"], w["net"])
    if tx:
        await exe("UPDATE withdrawals SET status='approved', tx_hash=? WHERE id=?", (tx, wid))
        await log_wallet_tx(w["user_id"], "withdraw", w["coin"], w["amount"], fee=w["fee"], tx_hash=tx, note=f"→ {w['address']}")
        try: await call.message.edit_text(f"✅ <b>Çekim #{wid} onaylandı</b>\nTX: <code>{tx}</code>")
        except Exception: pass
        try:
            await bot.send_message(
                w["user_id"],
                f"✅ <b>Çekiminiz Onaylandı!</b>\n\n🧾 Talep: #{wid}\n"
                f"💰 Gönderilen: <b>{num(w['net'])} {coin_display(w['coin'])}</b>\n"
                f"📬 Adres: <code>{w['address']}</code>\n🔗 TX: <code>{tx}</code>\n\n"
                f"⏱ Çekiminiz ağda göründükten 30 saniye sonra onaylanır.",
                reply_markup=ikb(home=True))
        except Exception: pass
    else:
        await exe("UPDATE withdrawals SET status='pending' WHERE id=?", (wid,))
        try:
            await call.message.edit_text(
                f"🚨 <b>Çekim #{wid} gönderilemedi!</b> (gas/bakiye/ağ sorunu olabilir)\n"
                f"💰 {num(w['net'])} {coin_display(w['coin'])} → <code>{w['address']}</code>\n\nTekrar deneyin veya reddedip iade edin.",
                reply_markup=ikb([("🔁 Tekrar Dene", f"wdadm_ok:{wid}"), ("❌ Reddet / İade", f"wdadm_no:{wid}")]))
        except Exception: pass

@admin_r.callback_query(F.data.startswith("wdadm_no:"))
async def wdadm_no(call: CallbackQuery, bot: Bot) -> None:
    if not is_admin(call.from_user.id): await call.answer("🚫", show_alert=True); return
    wid = int(call.data.split(":")[1])
    if not await exec_count("UPDATE withdrawals SET status='rejected' WHERE id=? AND status='pending'", (wid,)):
        await call.answer("Bu talep zaten işlenmiş.", show_alert=True); return
    w = await one("SELECT * FROM withdrawals WHERE id=?", (wid,))
    await add_balance(w["user_id"], w["coin"], w["amount"])
    await log_wallet_tx(w["user_id"], "withdraw_refund", w["coin"], w["amount"], note=f"Reddedilen çekim #{wid}")
    try: await call.message.edit_text(f"❌ <b>Çekim #{wid} reddedildi</b> — {num(w['amount'])} {coin_display(w['coin'])} iade edildi.")
    except Exception: pass
    try:
        await bot.send_message(w["user_id"], f"❌ <b>Çekim talebiniz (#{wid}) reddedildi.</b>\n\n"
                               f"💰 {num(w['amount'])} {coin_display(w['coin'])} bakiyenize iade edildi.\n"
                               f"Detay için admin ile iletişime geçebilirsiniz.", reply_markup=ikb(home=True))
    except Exception: pass
    await call.answer()

@admin_r.callback_query(F.data.startswith("adm_tem_iade:"))
async def adm_tem_iade(call: CallbackQuery, bot: Bot) -> None:
    if not is_admin(call.from_user.id): await call.answer("🚫", show_alert=True); return
    uid = int(call.data.split(":")[1])
    r = await one("SELECT * FROM collateral WHERE user_id=?", (uid,))
    if not r or not await exec_count("DELETE FROM collateral WHERE user_id=?", (uid,)):
        await call.answer("Teminat yok.", show_alert=True); return
    refund = max(0.0, r["amount"] - (r.get("granted_amt") or 0))     # admin'in hediye ettiği kısım bakiyeye dönmez
    if refund > 0:
        await add_balance(uid, r["coin"], refund)
        await log_wallet_tx(uid, "collateral_refund", r["coin"], refund, note="Teminat iadesi")
    try: await call.message.edit_text(f"↩️ {num(refund)} {coin_display(r['coin'])} teminat iade edildi ({uid}). Teminat kaydı silindi.")
    except Exception: pass
    try: await bot.send_message(uid, f"↩️ Teminatınız kaldırıldı. İade edilen: <b>{num(refund)} {coin_display(r['coin'])}</b>. Listeden çıkarıldınız.")
    except Exception: pass
    if refund > 0:
        await announce(bot, f"{await get_username(uid)} {usd_fmt(r['usd_value'] * refund / r['amount'])}$ {r['kind']} Teminatı İade Edilmiştir.")
    await refresh_tlist(bot)
    await call.answer()

# ── Fon gönder / duyuru / bakiye yükle / ban ──
@admin_r.message(StateFilter(AdminFSM.send_to), F.text)
async def adm_send_to(msg: Message, state: FSMContext) -> None:
    if not is_admin(msg.from_user.id): return
    await state.update_data(send_to=msg.text.strip())
    await state.set_state(AdminFSM.send_amt)
    await msg.answer("💰 Coin:Miktar (örnek: USDT_TRC20:10.5):")

@admin_r.message(StateFilter(AdminFSM.send_amt), F.text)
async def adm_send_amt(msg: Message, state: FSMContext) -> None:
    if not is_admin(msg.from_user.id): return
    try:
        coin_str, amt_str = msg.text.strip().split(":")
        coin, amount = normalize_coin(coin_str.strip()), float(amt_str.strip())
    except Exception:
        await msg.answer("❌ Format: USDT_TRC20:10.5"); return
    data = await state.get_data()
    await state.clear()
    await msg.answer(f"⏳ {amount} {coin_display(coin)} → {data['send_to']} gönderiliyor...")
    tx = await master_send(coin, data["send_to"], amount)
    await msg.answer(f"✅ TX: <code>{tx}</code>" if tx else "❌ Gönderim başarısız!")

@admin_r.message(StateFilter(AdminFSM.broadcast), F.text)
async def adm_broadcast(msg: Message, state: FSMContext, bot: Bot) -> None:
    if not is_admin(msg.from_user.id): return
    await state.clear()
    users = await many("SELECT user_id FROM users WHERE is_banned=0")
    ok = fail = 0
    for u in users:
        try:
            await bot.send_message(u["user_id"], f"📢 <b>Duyuru:</b>\n\n{esc(msg.text)}"); ok += 1
        except Exception:
            fail += 1
        await asyncio.sleep(0.05)
    await msg.answer(f"📢 Tamamlandı! ✅{ok} ❌{fail}")

@admin_r.message(StateFilter(AdminFSM.add_bal_uid), F.text)
async def adm_add_bal_uid(msg: Message, state: FSMContext) -> None:
    if not is_admin(msg.from_user.id): return
    text = msg.text.strip()
    if text.lower() == "iptal":
        await state.clear(); await msg.answer("❌ İptal."); return
    target_id = None
    if text.startswith("@"):
        row = await one("SELECT user_id FROM users WHERE LOWER(username)=LOWER(?)", (text[1:],))
        target_id = row["user_id"] if row else None
    else:
        try: target_id = int(text)
        except ValueError: pass
    if not target_id:
        await msg.answer("❌ Kullanıcı bulunamadı. ID veya @kullanıcıadı girin:"); return
    await exe("INSERT OR IGNORE INTO users(user_id) VALUES(?)", (target_id,))
    await state.update_data(target_id=target_id)
    await state.set_state(AdminFSM.add_bal_coin)
    await msg.answer(f"✅ Kullanıcı: <code>{target_id}</code>\n\nHangi coin?", reply_markup=ikb(
        [("💎 USDT TRC20", "adm_bal_coin:USDT_TRC20"), ("⚡ TRX", "adm_bal_coin:TRX")], [("🔷 ETH", "adm_bal_coin:ETH")]))

@admin_r.callback_query(F.data.startswith("adm_bal_coin:"), StateFilter(AdminFSM.add_bal_coin))
async def adm_add_bal_coin(call: CallbackQuery, state: FSMContext) -> None:
    if not is_admin(call.from_user.id): await call.answer("🚫", show_alert=True); return
    coin = call.data.split(":")[1]
    await state.update_data(coin=coin)
    await state.set_state(AdminFSM.add_bal_amt)
    data = await state.get_data()
    await call.message.edit_text(f"✅ Coin: <b>{coin_display(coin)}</b>\nKullanıcı: <code>{data['target_id']}</code>\n\nMiktarı girin:")
    await call.answer()

async def _credit_by_admin(bot: Bot, admin_id: int, target_id: int, coin: str, amount: float) -> str:
    new_bal = await add_balance(target_id, coin, amount)
    await log_wallet_tx(target_id, "deposit", coin, amount, note=f"Admin yükledi ({admin_id})")
    try:
        await bot.send_message(target_id, f"📥 <b>Bakiyenize Yükleme Yapıldı!</b>\n\n💰 +{num(amount)} <b>{coin_display(coin)}</b>\n"
                               f"📊 Yeni bakiye: <b>{num(new_bal)} {coin_display(coin)}</b>")
    except Exception: pass
    return (f"✅ <b>Bakiye Yüklendi!</b>\n\n👤 <code>{target_id}</code>\n💰 +{num(amount)} {coin_display(coin)}\n"
            f"📊 Yeni bakiye: <b>{num(new_bal)} {coin_display(coin)}</b>")

@admin_r.message(StateFilter(AdminFSM.add_bal_amt), F.text)
async def adm_add_bal_amt(msg: Message, state: FSMContext, bot: Bot) -> None:
    if not is_admin(msg.from_user.id): return
    if msg.text.strip().lower() == "iptal":
        await state.clear(); await msg.answer("❌ İptal."); return
    try:
        amount = float(msg.text.strip().replace(",", "."))
        if amount <= 0: raise ValueError
    except ValueError:
        await msg.answer("❌ Geçersiz miktar. Pozitif sayı girin:"); return
    data = await state.get_data()
    await state.clear()
    await msg.answer(await _credit_by_admin(bot, msg.from_user.id, data["target_id"], data["coin"], amount))

@admin_r.message(Command("teminatver"))
async def cmd_teminatver(msg: Message, bot: Bot) -> None:
    """Admin, istediği kullanıcıyı bakiyesinden düşmeden teminatlı olarak listeye ekler."""
    if not is_admin(msg.from_user.id):
        await msg.answer("🚫 Yetkisiz!"); return
    text = msg.text or ""
    usage = ("🛡 <b>Teminat Ver (admin)</b>\n\n<code>/teminatver @kullanici miktar USDT|TRX TÜR</code>\n"
             "<code>/teminatver TelegramID miktar USDT TÜR</code>\n<i>Örnek: /teminatver @ahmet 1000 USDT SAHA</i>\n\n"
             "Kullanıcının bakiyesinden düşülmez. Zaten teminatı varsa (aynı coin) miktar üstüne eklenir.")
    target_id, _, span = await resolve_target(msg, text)
    amount = coin = None
    kind_parts = []
    for m in re.finditer(r"\S+", text):
        if m.start() == 0 or (span and span[0] <= m.start() < span[1]):
            continue
        p = m.group()
        if target_id is None and span is None:
            try:
                target_id = int(p); continue
            except ValueError:
                pass
        if amount is None:
            try:
                amount = float(p.replace(",", ".")); continue
            except ValueError:
                pass
        if coin is None and p.upper() in COINS:
            coin = normalize_coin(p); continue
        kind_parts.append(p)
    if not (target_id and amount and amount > 0 and coin in ("USDT_TRC20", "TRX")):
        await msg.answer(usage + ("\n\n⚠️ Kullanıcı bulunamadı (botu başlatmış olmalı)." if span and not target_id else "")); return
    prices = await get_prices()
    price = 1.0 if coin == "USDT_TRC20" else prices.get(coin)
    if not price:
        await msg.answer("⚠️ Güncel fiyat alınamadı, biraz sonra tekrar deneyin."); return
    kind = esc(" ".join(kind_parts).upper()[:20]) or "TEMİNATLI"
    await exe("INSERT OR IGNORE INTO users(user_id) VALUES(?)", (target_id,))
    usd = amount * price
    ex = await one("SELECT * FROM collateral WHERE user_id=?", (target_id,))
    old_usd = ex["usd_value"] if ex and ex["coin"] == coin else None
    if ex and ex["coin"] == coin:
        await exe("UPDATE collateral SET amount=amount+?, usd_value=usd_value+?, granted_amt=COALESCE(granted_amt,0)+?, kind=?, active=1 WHERE user_id=?",
                  (amount, usd, amount, kind, target_id))
    elif ex:
        await exe("UPDATE collateral SET coin=?, amount=?, usd_value=?, granted_amt=?, kind=?, active=1 WHERE user_id=?",
                  (coin, amount, usd, amount, kind, target_id))
    else:
        await exe("INSERT INTO collateral(user_id,coin,amount,usd_value,kind,granted_amt) VALUES(?,?,?,?,?,?)",
                  (target_id, coin, amount, usd, kind, amount))
    row = await one("SELECT * FROM collateral WHERE user_id=?", (target_id,))
    await msg.answer(
        f"✅ <b>Teminatlı kullanıcı eklendi</b>\n\n👤 {await get_username(target_id)} (<code>{target_id}</code>)\n"
        f"🛡 Toplam teminat: <b>{num(row['amount'])} {coin_display(row['coin'])}</b> (≈ {row['usd_value']:.2f}$)\n"
        f"🏷 Tür: <b>{row['kind']}</b>\n🟢 Durum: Aktif")
    try:
        await bot.send_message(target_id, f"🛡 <b>Teminatlı kullanıcı olarak eklendiniz!</b>\n\n"
                               f"Teminat: <b>{num(row['amount'])} {coin_display(row['coin'])}</b>\n🏷 Tür: <b>{row['kind']}</b>\n"
                               f"<i>/aktif ve /pasif ile durumunuzu değiştirebilirsiniz.</i>")
    except Exception: pass
    if old_usd is not None:
        await announce(bot, f"{await get_username(target_id)} {row['kind']} için {usd_fmt(old_usd)}$ teminatına {usd_fmt(usd)}$ daha eklemiştir. "
                            f"Güncel Teminatı {usd_fmt(row['usd_value'])}$ olmuştur. Hayırlı olsun.")
    else:
        await announce(bot, f"{await get_username(target_id)} {row['kind']} için {usd_fmt(row['usd_value'])}$ teminat bırakmıştır. Hayırlı olsun.")
    await refresh_tlist(bot)

async def _admin_target(msg: Message, args: List[str]):
    """Komuttan kullanıcıyı çözer: Telegram ID veya @kullanici. (uid, kalan_argümanlar) döner."""
    uid, rest = None, []
    tid, _, span = await resolve_target(msg, msg.text or "")
    if span is not None:
        uid = tid
        rest = [a for a in args if not a.startswith("@")]
    else:
        for i, a in enumerate(args):
            if a.lstrip("-").isdigit() and uid is None:
                uid = int(a)
            else:
                rest.append(a)
    return uid, rest

@admin_r.message(Command("ban", "unban"))
async def cmd_ban_unban(msg: Message, command: CommandObject, bot: Bot) -> None:
    if not is_admin(msg.from_user.id):
        await msg.answer("🚫 Yetkisiz!"); return
    ban = command.command.lower() == "ban"
    uid, _ = await _admin_target(msg, (command.args or "").split())
    if not uid:
        await msg.answer(f"Kullanım: <code>/{command.command} KullanıcıID</code> (veya @kullanici)"); return
    if uid in ADMIN_IDS:
        await msg.answer("❌ Adminler yasaklanamaz."); return
    await exe("INSERT OR IGNORE INTO users(user_id) VALUES(?)", (uid,))
    await exe("UPDATE users SET is_banned=? WHERE user_id=?", (1 if ban else 0, uid))
    try: await bot.send_message(uid, "🚫 Hesabınız yasaklandı." if ban else "✅ Yasağınız kaldırıldı.")
    except Exception: pass
    await msg.answer(f"{'🚫 Yasaklandı' if ban else '✅ Yasak kaldırıldı'}: {await get_username(uid)} (<code>{uid}</code>)")

@admin_r.message(Command("teminatsil"))
async def cmd_teminatsil(msg: Message, command: CommandObject, bot: Bot) -> None:
    """Kısmi teminat silme.  /teminatsil ID 500  → siler (iade yok) · /teminatsil ID 500$ iade → bakiyeye iade ederek düşer."""
    if not is_admin(msg.from_user.id):
        await msg.answer("🚫 Yetkisiz!"); return
    usage = ("🗑 <b>Kısmi Teminat Sil</b>\n\n<code>/teminatsil KullanıcıID miktar</code> — teminattan düşer, iade <b>edilmez</b>\n"
             "<code>/teminatsil KullanıcıID miktar iade</code> — düşer ve bakiyesine iade eder\n"
             "<i>Miktar teminat biriminde (örn 50) ya da dolar olarak (örn 500$) yazılabilir. Tamamı için panelden iade butonunu kullanın.</i>")
    uid, rest = await _admin_target(msg, (command.args or "").split())
    refund_flag = any(a.lower() in ("iade", "iadeli") for a in rest)
    rest = [a for a in rest if a.lower() not in ("iade", "iadeli")]
    if not uid or not rest:
        await msg.answer(usage); return
    col = await one("SELECT * FROM collateral WHERE user_id=?", (uid,))
    if not col:
        await msg.answer("❌ Bu kullanıcının teminatı yok."); return
    raw = rest[0]
    try:
        if raw.endswith("$"):
            x = float(raw[:-1].replace(",", ".")) / (col["usd_value"] / col["amount"])
        else:
            x = float(raw.replace(",", "."))
    except (ValueError, ZeroDivisionError):
        await msg.answer(usage); return
    cd = coin_display(col["coin"])
    granted = col.get("granted_amt") or 0
    paid = max(0.0, col["amount"] - granted)
    if x <= 0 or x >= col["amount"] - 1e-9:
        await msg.answer(f"❌ Miktar 0 ile teminat ({num(col['amount'])} {cd}) arasında olmalı. Tamamı için panelden iade butonunu kullanın."); return
    if refund_flag:
        if x > paid + 1e-9:
            await msg.answer(f"❌ İade edilebilir en fazla: <b>{num(paid)} {cd}</b> (kalan kısım admin tarafından verilmiş)."); return
        new_granted = granted
    else:
        new_granted = max(0.0, granted - max(0.0, x - paid))      # önce kullanıcının kendi yatırdığı kısımdan düşülür
    new_amt = col["amount"] - x
    new_usd = col["usd_value"] * new_amt / col["amount"]
    removed_usd = col["usd_value"] - new_usd
    if not await exec_count("UPDATE collateral SET amount=?, usd_value=?, granted_amt=? WHERE user_id=? AND amount=?",
                            (new_amt, new_usd, new_granted, uid, col["amount"])):
        await msg.answer("❌ İşlem başarısız (teminat değişti), tekrar deneyin."); return
    if refund_flag:
        await add_balance(uid, col["coin"], x)
        await log_wallet_tx(uid, "collateral_refund", col["coin"], x, note="Admin kısmi teminat iadesi")
    await msg.answer(f"✅ <b>Kısmi teminat {'iade edildi' if refund_flag else 'silindi'}</b>\n\n👤 {await get_username(uid)} (<code>{uid}</code>)\n"
                     f"➖ {num(x)} {cd} (≈ {removed_usd:.2f}$)\n🛡 Kalan teminat: <b>{num(new_amt)} {cd}</b> (≈ {new_usd:.2f}$)")
    try:
        await bot.send_message(uid, f"🛡 Teminatınızdan <b>{num(x)} {cd}</b> {'iade edilerek bakiyenize eklendi' if refund_flag else 'admin tarafından düşüldü'}.\n"
                                    f"Kalan teminat: <b>{num(new_amt)} {cd}</b>")
    except Exception: pass
    if refund_flag:
        await announce(bot, f"{await get_username(uid)} {col['kind']} faaliyeti için bıraktığı {usd_fmt(col['usd_value'])}$ teminatından {usd_fmt(removed_usd)}$ kısmi çekim yapmıştır. "
                            f"Güncel aktif teminatı {usd_fmt(new_usd)}$'dır.")
    await refresh_tlist(bot)

@admin_r.message(Command("addbal"))
async def cmd_addbal(msg: Message, bot: Bot) -> None:
    if not is_admin(msg.from_user.id):
        await msg.answer("🚫 Yetkisiz!"); return
    text = msg.text or ""
    target_id, _, span = await resolve_target(msg, text)
    amount = coin = None
    for m in re.finditer(r"\S+", text):
        if m.start() == 0 or (span and span[0] <= m.start() < span[1]):
            continue
        p = m.group()
        if target_id is None and span is None:
            try:
                target_id = int(p); continue
            except ValueError:
                pass
        if amount is None:
            try:
                amount = float(p.replace(",", ".")); continue
            except ValueError:
                pass
        if coin is None and p.upper() in COINS:
            coin = normalize_coin(p)
    if not (target_id and amount and amount > 0 and coin):
        await msg.answer("❌ <b>Hatalı kullanım!</b>\n\n<code>/addbal @kullanici miktar coin</code>\n"
                         "<code>/addbal TelegramID miktar coin</code>\n<i>Örnek: /addbal @ahmet 50 USDT</i>")
        return
    await exe("INSERT OR IGNORE INTO users(user_id) VALUES(?)", (target_id,))
    await msg.answer(await _credit_by_admin(bot, msg.from_user.id, target_id, coin, amount))

@admin_r.callback_query(F.data.startswith("adm_ban:"))
async def adm_ban(call: CallbackQuery, bot: Bot) -> None:
    if not is_admin(call.from_user.id): await call.answer("🚫", show_alert=True); return
    uid = int(call.data.split(":")[1])
    await exe("UPDATE users SET is_banned=1 WHERE user_id=?", (uid,))
    try: await bot.send_message(uid, "🚫 Hesabınız yasaklandı.")
    except Exception: pass
    await call.answer(f"🚫 {uid} yasaklandı", show_alert=True)

@admin_r.callback_query(F.data.startswith("adm_unban:"))
async def adm_unban(call: CallbackQuery, bot: Bot) -> None:
    if not is_admin(call.from_user.id): await call.answer("🚫", show_alert=True); return
    uid = int(call.data.split(":")[1])
    await exe("UPDATE users SET is_banned=0 WHERE user_id=?", (uid,))
    try: await bot.send_message(uid, "✅ Yasağınız kaldırıldı.")
    except Exception: pass
    await call.answer(f"✅ {uid} yasak kaldırıldı", show_alert=True)

# ═══════════════════════════════════════════════════════════
#  DEPOSIT MONİTÖRÜ + SWEEP
# ═══════════════════════════════════════════════════════════

TRX_FEE_RESERVE = float(os.getenv("TRX_FEE_RESERVE", "2.0"))
ETH_FEE_RESERVE = float(os.getenv("ETH_FEE_RESERVE", "0.002"))
_sweeping: set = set()

async def sweep_to_master(coin: str, addr: str, privkey: str, amount: float) -> Optional[str]:
    c = normalize_coin(coin)
    try:
        if c == "TRX":
            amt = amount - TRX_FEE_RESERVE
            return await send_tron(addr, privkey, MASTER_TRX_ADDR, amt, "TRX") if amt > 0.001 else None
        if c == "USDT_TRC20":
            if amount <= 0.01: return None
            if await chain_bal_trx(addr) < TRX_FEE_RESERVE:
                log.info("Gas TRX gönderiliyor: %s", addr)
                if not await send_tron(MASTER_TRX_ADDR, MASTER_TRX_KEY, addr, TRX_FEE_RESERVE, "TRX"):
                    return None
                await asyncio.sleep(5)
            return await send_tron(addr, privkey, MASTER_TRX_ADDR, amount, "USDT_TRC20")
        if c == "ETH":
            amt = amount - ETH_FEE_RESERVE
            return await send_eth(privkey, MASTER_ETH_ADDR, amt) if amt > 0.0001 else None
    except Exception as e:
        log.error("Sweep hatası %s %s: %s", coin, addr, e)
    return None

async def _do_sweep(bot: Bot, coin: str, addr: str, privkey: str, amount: float, dep_id: int) -> None:
    try:
        await asyncio.sleep(10)
        tx = await sweep_to_master(coin, addr, privkey, amount)
        if tx:
            c = normalize_coin(coin)
            left = {"TRX": TRX_FEE_RESERVE, "ETH": ETH_FEE_RESERVE}.get(c, 0.0)
            await exe("UPDATE deposit_addr SET pending_bal=? WHERE id=?", (left, dep_id))
            await exe("INSERT INTO wallet_tx(user_id,type,coin,amount,tx_hash,note) VALUES(?,?,?,?,?,?)",
                      (0, "sweep", c, amount, tx, f"dep_id:{dep_id} → master"))
            master = MASTER_ETH_ADDR if c == "ETH" else MASTER_TRX_ADDR
            for aid in ADMIN_IDS:
                try:
                    await bot.send_message(aid, f"🔄 <b>Sweep Tamamlandı</b>\n💰 {num(amount)} {coin_display(coin)}\n"
                                           f"📬 Master: <code>{master}</code>\n🔗 TX: <code>{tx}</code>")
                except Exception: pass
        else:
            log.warning("Sweep başarısız: %s %s (miktar küçük veya gas yetersiz)", coin, addr)
    finally:
        _sweeping.discard(dep_id)

async def deposit_monitor(bot: Bot) -> None:
    log.info("Deposit monitörü başlatıldı")
    while True:
        try:
            for a in await many("SELECT * FROM deposit_addr WHERE status='waiting' ORDER BY created_at DESC"):
                if a["id"] in _sweeping:
                    continue
                try:
                    bal = await chain_balance(a["coin"], a["address"])
                    new_amount = bal - float(a["pending_bal"] or 0)
                    if new_amount > 0.000001:
                        await exe("UPDATE deposit_addr SET received=received+?, pending_bal=? WHERE id=?",
                                  (new_amount, bal, a["id"]))
                        total = await add_balance(a["user_id"], a["coin"], new_amount)
                        await log_wallet_tx(a["user_id"], "deposit", a["coin"], new_amount)
                        log.info("Deposit: user=%s +%s %s", a["user_id"], new_amount, a["coin"])
                        try:
                            await bot.send_message(
                                a["user_id"],
                                f"📥 <b>Bakiye Yüklendi!</b>\n\n💰 +{num(new_amount)} {coin_display(a['coin'])}\n"
                                f"📊 Toplam bakiye: <b>{num(total)} {coin_display(a['coin'])}</b>",
                                reply_markup=ikb([("💼 Cüzdan", "wallet")], home=True))
                        except Exception: pass
                        _sweeping.add(a["id"])
                        asyncio.create_task(_do_sweep(bot, a["coin"], a["address"], a["privkey"], bal, a["id"]))
                except Exception as e:
                    log.warning("Deposit monitor hata: %s", e)
        except Exception as e:
            log.error("Deposit monitor kritik: %s", e)
        await asyncio.sleep(MONITOR_SEC)

# ═══════════════════════════════════════════════════════════
#  YEDEKLEME / GERİ YÜKLEME  (Railway'de dosya sistemi silinse bile veri kaybolmasın)
#  Bakiyeler, teminatlar, emojiler, GIF, ayarlar — hepsi tek DB dosyasında; o dosya gruba yedeklenir.
# ═══════════════════════════════════════════════════════════
_backup_lock = asyncio.Lock()

def _make_backup_file() -> str:
    """Çalışan DB'nin tutarlı bir kopyasını (sqlite backup API) geçici dosyaya alır."""
    tmpdir = tempfile.mkdtemp(prefix="ahbapbk_")
    path = os.path.join(tmpdir, f"ahbap_backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.db")
    src = sqlite3.connect(DB_PATH)
    dst = sqlite3.connect(path)
    try:
        src.backup(dst)
    finally:
        dst.close(); src.close()
    return path

async def do_backup(bot: Bot, manual: bool = False) -> bool:
    gid = await get_backup_group()
    if not gid:
        return False
    async with _backup_lock:
        path = None
        try:
            path = await asyncio.to_thread(_make_backup_file)
            from aiogram.types import FSInputFile
            users = (await one("SELECT COUNT(*) c FROM users") or {}).get("c", 0)
            sent = await bot.send_document(
                gid, FSInputFile(path),
                caption=f"💾 Ahbap yedek • {datetime.now().strftime('%d.%m.%Y %H:%M:%S')} • {users} kullanıcı",
                disable_notification=True,
            )
            # Son yedeği sabitle: yeniden başlatmada otomatik geri yüklenebilsin
            try:
                await bot.pin_chat_message(gid, sent.message_id, disable_notification=True)
            except Exception as e:
                log.warning("Yedek sabitlenemedi (botta 'mesaj sabitle' yetkisi yok): %s", e)
            # Eski yedek mesajını sil (grup şişmesin)
            old = await cfg_get("last_backup_msg")
            if old and old != sent.message_id:
                try: await bot.delete_message(gid, old)
                except Exception: pass
            await cfg_set("last_backup_msg", sent.message_id)
            return True
        except Exception as e:
            log.error("Yedekleme hatası: %s", e)
            return False
        finally:
            if path:
                shutil.rmtree(os.path.dirname(path), ignore_errors=True)

async def backup_loop(bot: Bot) -> None:
    await asyncio.sleep(20)
    while True:
        try:
            await do_backup(bot)
        except Exception as e:
            log.error("backup_loop: %s", e)
        await asyncio.sleep(BACKUP_EVERY_SEC)

def _db_is_valid(path: str) -> bool:
    try:
        c = sqlite3.connect(path)
        try:
            names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        finally:
            c.close()
        return {"settings", "users", "balances"} <= names
    except Exception:
        return False

def _apply_restore(path: str) -> None:
    for ext in ("-wal", "-shm"):
        try: os.remove(DB_PATH + ext)
        except FileNotFoundError: pass
    shutil.copyfile(path, DB_PATH)

async def _db_is_empty() -> bool:
    try:
        u = await one("SELECT COUNT(*) c FROM users")
        b = await one("SELECT COUNT(*) c FROM balances")
        return not (u and u["c"]) and not (b and b["c"])
    except Exception:
        return True

async def auto_restore(bot: Bot) -> None:
    """Açılışta DB boşsa, yedek grubunda sabitlenmiş son yedeği indirip geri yükler."""
    gid = BACKUP_GROUP_ENV or await get_backup_group()
    if not gid or not await _db_is_empty():
        return
    try:
        chat = await bot.get_chat(gid)
        pm = chat.pinned_message
        if not pm or not pm.document:
            log.warning("Yedek grubunda sabitli yedek bulunamadı; geri yükleme atlandı.")
            return
        tmpdir = tempfile.mkdtemp(prefix="ahbaprs_")
        path = os.path.join(tmpdir, "restore.db")
        await bot.download(pm.document.file_id, destination=path)
        if not _db_is_valid(path):
            log.error("Yedek dosyası geçersiz, geri yüklenmedi.")
            return
        await asyncio.to_thread(_apply_restore, path)
        shutil.rmtree(tmpdir, ignore_errors=True)
        log.info("✅ Veritabanı yedekten geri yüklendi.")
    except Exception as e:
        log.error("Otomatik geri yükleme başarısız: %s", e)

@admin_r.message(StateFilter(AdminFSM.restore), F.document)
async def adm_restore_file(msg: Message, state: FSMContext, bot: Bot) -> None:
    if not is_admin(msg.from_user.id): return
    tmpdir = tempfile.mkdtemp(prefix="ahbaprs_")
    path = os.path.join(tmpdir, "restore.db")
    try:
        await bot.download(msg.document.file_id, destination=path)
        if not _db_is_valid(path):
            await msg.answer("❌ Geçerli bir Ahbap yedek dosyası değil."); return
        await asyncio.to_thread(_apply_restore, path)
        await state.clear()
        await db_init()
        await load_emojis()
        await msg.answer("✅ <b>Yedek yüklendi.</b> Bakiyeler, teminatlar, emojiler ve ayarlar geri geldi.")
    except Exception as e:
        await msg.answer(f"❌ Geri yükleme hatası: <code>{esc(str(e))}</code>")
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

@admin_r.message(StateFilter(AdminFSM.restore), F.text)
async def adm_restore_text(msg: Message, state: FSMContext) -> None:
    if not is_admin(msg.from_user.id): return
    if msg.text.strip().lower() == "iptal":
        await state.clear(); await msg.answer("❌ İptal.")
    else:
        await msg.answer("❌ Lütfen <code>.db</code> yedek dosyasını gönderin ya da <b>iptal</b> yazın.")


# ═══════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════

async def main() -> None:
    bot = Bot(token=BOT_TOKEN, default=DefaultBotProperties(parse_mode="HTML"))
    await db_init()
    await auto_restore(bot)          # Railway DB'yi sıfırladıysa son yedeği geri yükle
    await db_init()
    log.info("DB hazır: %s", DB_PATH)
    await load_emojis()
    bot.session.middleware(emoji_request_mw)          # özel emoji / buton ikonu katmanı
    dp = Dispatcher(storage=MemoryStorage())
    dp["bot"] = bot
    dp.include_router(admin_r)
    dp.include_router(user_r)
    asyncio.create_task(deposit_monitor(bot))
    asyncio.create_task(backup_loop(bot))
    log.info("%s Bot v6.2 | Admin: %s | Fee: %.1f%%", BRAND, ADMIN_IDS, FEE_PERCENT)
    await dp.start_polling(bot, allowed_updates=dp.resolve_used_update_types())

if __name__ == "__main__":
    asyncio.run(main())
