"""
IDS Snort Alert Monitor — Main Application Entry Point

FastAPI server yang menjalankan:
1. Snort log watcher (background task)
2. REST API untuk monitoring status
3. Telegram alert forwarding (real-time)

Jalankan:
    uvicorn app.main:app --reload --port 8000
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI
from loguru import logger

from app.api.routes import router
from app.config import get_settings
from app.core.formatter import format_startup_message
from app.services.notifier import get_telegram
from app.services.watcher import get_watcher

settings = get_settings()


# ── Lifespan (startup / shutdown) ─────────────────────────────
@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifecycle hooks — mulai watcher saat startup, stop saat shutdown."""

    # ── Startup ───────────────────────────────────────────────
    logger.info(f"🚀 Memulai {settings.APP_NAME}")
    logger.info(f"   Snort log  : {settings.SNORT_LOG_PATH}")
    logger.info(f"   Poll       : {settings.LOG_POLL_INTERVAL}s")
    logger.info(f"   Dedup      : {settings.DEDUP_COOLDOWN}s")
    logger.info(f"   Rate limit : {settings.TELEGRAM_RATE_LIMIT} msg/s")

    telegram = get_telegram()
    watcher = get_watcher()

    # Kirim notifikasi startup ke Telegram
    if telegram.is_configured:
        await telegram.send(format_startup_message())
        logger.info("✅ Telegram notifikasi aktif")
    else:
        logger.warning("⚠️ Telegram belum dikonfigurasi — alert tidak akan dikirim")

    # Jalankan watcher sebagai background task
    watcher_task = asyncio.create_task(watcher.watch())
    logger.info("✅ Snort watcher berjalan di background")

    yield

    # ── Shutdown ──────────────────────────────────────────────
    logger.info("🛑 Mematikan service...")
    watcher.stop()

    # Tunggu watcher selesai (max 5 detik)
    try:
        await asyncio.wait_for(watcher_task, timeout=5.0)
    except asyncio.TimeoutError:
        watcher_task.cancel()
        logger.warning("Watcher task di-cancel (timeout)")

    await telegram.close()
    logger.info("👋 Service IDS dihentikan. Sampai jumpa!")


# ── FastAPI App ───────────────────────────────────────────────
app = FastAPI(
    title=settings.APP_NAME,
    version="1.0.0",
    description=(
        "Middleware IDS — memantau file alert Snort secara real-time "
        "dan mengirim notifikasi yang diformat dengan menarik ke Telegram Bot."
    ),
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

# ── Register Router ───────────────────────────────────────────
app.include_router(router)
