"""
Routes — Semua endpoint FastAPI untuk monitoring IDS.

Endpoint:
    GET  /           → Info service
    GET  /health      → Health check (watcher + Telegram)
    GET  /stats       → Statistik alert yang diproses
    POST /test-alert  → Kirim contoh alert ke Telegram
"""

from fastapi import APIRouter

from app.config import get_settings
from app.core.formatter import format_telegram_alert
from app.services.notifier import get_telegram
from app.services.parser import parse_alert
from app.services.watcher import get_watcher

router = APIRouter()
settings = get_settings()


# ── Root ──────────────────────────────────────────────────────
@router.get("/", tags=["Root"])
async def root():
    """Informasi dasar service."""
    return {
        "service": settings.APP_NAME,
        "status": "running",
        "docs": "/docs",
    }


# ── Health Check ──────────────────────────────────────────────
@router.get("/health", tags=["Health"])
async def health():
    """Health check — cek status watcher dan Telegram."""
    watcher = get_watcher()
    telegram = get_telegram()

    return {
        "status": "healthy" if watcher.stats["running"] else "degraded",
        "watcher": watcher.stats,
        "telegram_configured": telegram.is_configured,
    }


# ── Statistics ────────────────────────────────────────────────
@router.get("/stats", tags=["Monitoring"])
async def stats():
    """Statistik alert yang sudah diproses."""
    watcher = get_watcher()
    return {
        "alerts_sent": watcher.stats["alerts_sent"],
        "alerts_deduped": watcher.stats["alerts_deduped"],
        "dedup_cache_size": watcher.stats["dedup_cache_size"],
        "log_path": watcher.stats["log_path"],
    }


# ── Test Alert ────────────────────────────────────────────────
@router.post("/test-alert", tags=["Testing"])
async def test_alert():
    """
    Kirim contoh alert ke Telegram untuk testing.
    Berguna untuk memverifikasi koneksi bot sebelum production.
    """
    sample_line = (
        "04/18-22:00:54.123456 [**] [1:1000004:2] "
        "SQL INJECTION DETECTED (CWE-89) [**] "
        "[Classification: Web Application Attack] "
        "[Priority: 1] {TCP} 192.168.1.100:54321 -> 192.168.175.10:80"
    )

    alert = parse_alert(sample_line)
    if alert is None:
        return {"status": "error", "message": "Gagal parse sample alert"}

    message = format_telegram_alert(alert)
    telegram = get_telegram()
    success = await telegram.send(message)

    return {
        "status": "sent" if success else "failed",
        "alert_preview": {
            "sid": alert.sid,
            "message": alert.message,
            "severity": alert.severity,
            "src": alert.src_ip,
            "dst": alert.target_port_str,
        },
    }
