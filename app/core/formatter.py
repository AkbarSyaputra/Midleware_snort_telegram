"""
Formatter — mengubah SnortAlert menjadi pesan Telegram
yang menarik, informatif, dan mudah dibaca.

Menggunakan HTML parse_mode agar lebih stabil dan fleksibel
dibanding MarkdownV2.
"""

from __future__ import annotations

from datetime import timedelta, timezone as tz

from app.core.sanitizer import escape_html
from app.services.parser import SnortAlert

# ── Timezone WIB (UTC+7) ─────────────────────────────────────
_WIB = tz(timedelta(hours=7))

# ── Emoji berdasarkan severity ────────────────────────────────
_SEVERITY_HEADER: dict[str, dict] = {
    "CRITICAL": {
        "emoji": "🔴",
        "bar": "🟥🟥🟥🟥🟥",
        "label": "KRITIS",
    },
    "HIGH": {
        "emoji": "🟠",
        "bar": "🟧🟧🟧🟧⬜",
        "label": "TINGGI",
    },
    "MEDIUM": {
        "emoji": "🟡",
        "bar": "🟨🟨🟨⬜⬜",
        "label": "SEDANG",
    },
    "LOW": {
        "emoji": "🟢",
        "bar": "🟩🟩⬜⬜⬜",
        "label": "RENDAH",
    },
}

# ── Emoji berdasarkan kategori serangan ───────────────────────
_CATEGORY_ICON: dict[str, str] = {
    "Reconnaissance": "🔍",
    "Port Scanning": "📡",
    "Brute Force": "🔓",
    "SQL Injection": "💉",
    "Cross-Site Scripting": "🕷️",
    "Denial of Service": "💥",
    "Path Traversal": "📂",
    "Unknown": "❓",
}

# ── Hashtag berdasarkan SID ───────────────────────────────────
_SID_HASHTAG: dict[int, str] = {
    1000001: "#ICMP #Ping #Recon",
    1000002: "#PortScan #Nmap #SYN",
    1000003: "#SSH #BruteForce",
    1000004: "#SQLInjection #CWE89",
    1000005: "#XSS #CWE79",
    1000006: "#ICMPFlood #DoS",
    1000007: "#PathTraversal #CVE202141773",
    1000008: "#FTP #BruteForce",
}


def format_telegram_alert(alert: SnortAlert) -> str:
    """
    Format SnortAlert menjadi pesan Telegram HTML yang menarik.

    Contoh output:
    ────────────────────────────
    🔴 ALERT KRITIS
    🟥🟥🟥🟥🟥
    ────────────────────────────
    💉 SQL INJECTION DETECTED (CWE-89)

    📋 Detail Serangan
    ├ SID    : 1000004
    ├ Rev    : 2
    ├ Kelas  : SQL Injection
    └ Prioritas : 1 (CRITICAL)

    🌐 Network
    ├ Sumber : 192.168.1.100:54321
    ├ Target : 192.168.175.10:80
    └ Proto  : TCP

    ⏰ 18 Apr 2026 · 22:00:54 WIB
    #SQLInjection #CWE89
    ────────────────────────────
    """
    sev = _SEVERITY_HEADER.get(alert.severity, _SEVERITY_HEADER["LOW"])
    cat_icon = _CATEGORY_ICON.get(alert.category, "❓")
    hashtags = _SID_HASHTAG.get(alert.sid, f"#SID{alert.sid}")

    # Escape HTML untuk semua data dari log
    safe_msg = escape_html(alert.message)
    safe_src = escape_html(alert.src_ip)
    safe_dst = escape_html(alert.target_port_str)
    safe_proto = escape_html(alert.protocol)
    safe_category = escape_html(alert.category)
    safe_class = escape_html(alert.classification) if alert.classification else "—"

    # Format source dengan port
    src_display = f"{safe_src}:{alert.src_port}" if alert.src_port else safe_src

    # Format timestamp — WIB (UTC+7)
    ts_wib = alert.timestamp.astimezone(_WIB)
    ts_formatted = ts_wib.strftime("%d %b %Y · %H:%M:%S WIB")

    # ── Bangun pesan ──────────────────────────────────────────
    lines = [
        f"{'━' * 24}",
        f"{sev['emoji']} <b>ALERT {sev['label']}</b>",
        f"{sev['bar']}",
        f"{'━' * 24}",
        f"",
        f"{cat_icon} <b>{safe_msg}</b>",
        f"",
        f"📋 <b>Detail Serangan</b>",
        f"├ SID       : <code>{alert.sid}</code>",
        f"├ Rev       : <code>{alert.rev}</code>",
        f"├ Kategori  : {safe_category}",
        f"├ Kelas     : {safe_class}",
        f"└ Prioritas : {alert.priority} ({alert.severity})",
        f"",
        f"🌐 <b>Network Info</b>",
        f"├ Sumber : <code>{src_display}</code>",
        f"├ Target : <code>{safe_dst}</code>",
        f"└ Proto  : <code>{safe_proto}</code>",
        f"",
        f"⏰ <i>{ts_formatted}</i>",
        f"{hashtags}",
        f"{'━' * 24}",
    ]

    return "\n".join(lines)


def format_startup_message() -> str:
    """Pesan saat service IDS mulai berjalan."""
    return (
        "━━━━━━━━━━━━━━━━━━━━━━━━\n"
        "🛡️ <b>IDS Monitor Aktif</b>\n"
        "━━━━━━━━━━━━━━━━━━━━━━━━\n\n"
        "✅ Snort log watcher berjalan\n"
        "✅ Telegram notifikasi aktif\n"
        "✅ Real-time alert forwarding\n\n"
        "🔒 Sistem pemantauan intrusi siap.\n"
        "━━━━━━━━━━━━━━━━━━━━━━━━"
    )


def format_error_message(error: str) -> str:
    """Pesan saat terjadi error pada service."""
    safe_error = escape_html(error)
    return (
        "━━━━━━━━━━━━━━━━━━━━━━━━\n"
        "⚠️ <b>IDS Monitor Error</b>\n"
        "━━━━━━━━━━━━━━━━━━━━━━━━\n\n"
        f"❌ {safe_error}\n\n"
        "🔄 Sistem akan mencoba ulang...\n"
        "━━━━━━━━━━━━━━━━━━━━━━━━"
    )
