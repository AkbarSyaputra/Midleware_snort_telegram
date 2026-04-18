"""
Sanitizer — membersihkan dan memvalidasi data dari log Snort
sebelum dikirim ke Telegram. Mencegah injection dan memastikan
data aman untuk ditampilkan.
"""

import re
from ipaddress import IPv4Address, IPv6Address
from typing import Optional

# ── Karakter berbahaya untuk Telegram MarkdownV2 ──────────────
# Karakter ini harus di-escape agar tidak merusak formatting
_MD_ESCAPE_CHARS = re.compile(r"([_\*\[\]\(\)~`>#+\-=\|{}\\.!])")

# ── Pattern validasi ─────────────────────────────────────────
_IP_V4_PATTERN = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$"
)
_PORT_RANGE = range(0, 65536)
_SID_RANGE = range(1, 10_000_000)
_PROTOCOL_WHITELIST = frozenset({"TCP", "UDP", "ICMP", "IP"})

# ── Batas panjang field ──────────────────────────────────────
MAX_MSG_LENGTH = 500
MAX_RAW_LOG_LENGTH = 2000


def sanitize_ip(ip: str) -> Optional[str]:
    """
    Validasi dan bersihkan alamat IP.
    Return None jika bukan IP valid.
    """
    ip = ip.strip()
    try:
        addr = IPv4Address(ip)
        return str(addr)
    except ValueError:
        pass
    try:
        addr = IPv6Address(ip)
        return str(addr)
    except ValueError:
        return None


def sanitize_port(port: Optional[str]) -> Optional[int]:
    """
    Validasi port number (0–65535).
    Return None jika invalid.
    """
    if port is None:
        return None
    try:
        p = int(port)
        return p if p in _PORT_RANGE else None
    except (ValueError, TypeError):
        return None


def sanitize_sid(sid: str) -> Optional[int]:
    """
    Validasi Snort Signature ID.
    Return None jika bukan angka valid.
    """
    try:
        s = int(sid)
        return s if s in _SID_RANGE else None
    except (ValueError, TypeError):
        return None


def sanitize_protocol(proto: str) -> str:
    """
    Validasi dan normalisasi protocol.
    Hanya izinkan TCP/UDP/ICMP/IP.
    """
    clean = proto.strip().upper()
    return clean if clean in _PROTOCOL_WHITELIST else "UNKNOWN"


def sanitize_message(msg: str) -> str:
    """
    Bersihkan pesan alert — strip whitespace berlebih,
    potong jika terlalu panjang, hapus karakter kontrol.
    """
    # Hapus karakter kontrol (kecuali newline)
    clean = re.sub(r"[\x00-\x09\x0b-\x1f\x7f]", "", msg)
    # Collapse whitespace berlebih
    clean = re.sub(r"\s+", " ", clean).strip()
    # Potong jika melebihi batas
    if len(clean) > MAX_MSG_LENGTH:
        clean = clean[:MAX_MSG_LENGTH] + "…"
    return clean


def sanitize_raw_log(raw: str) -> str:
    """
    Bersihkan raw log line — potong jika terlalu panjang.
    """
    clean = raw.strip()
    if len(clean) > MAX_RAW_LOG_LENGTH:
        clean = clean[:MAX_RAW_LOG_LENGTH] + "…"
    return clean


def escape_markdown_v2(text: str) -> str:
    """
    Escape karakter khusus untuk Telegram MarkdownV2.
    Diperlukan agar pesan tidak error saat dikirim.
    """
    return _MD_ESCAPE_CHARS.sub(r"\\\1", text)


def escape_html(text: str) -> str:
    """
    Escape karakter khusus untuk Telegram HTML mode.
    Lebih aman dan mudah dibanding MarkdownV2.
    """
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )
