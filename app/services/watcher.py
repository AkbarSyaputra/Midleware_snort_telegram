"""
Snort Log Watcher — memantau file alert Snort secara real-time.

Menggunakan teknik tail -f (seek ke akhir file, polling baris baru).
Mendukung log rotation (file diganti/dikosongkan oleh Snort).
Termasuk deduplikasi alert berdasarkan time-window.
"""

from __future__ import annotations

import asyncio
import time
from pathlib import Path
from typing import Optional

from loguru import logger

from app.config import get_settings
from app.core.formatter import format_telegram_alert
from app.services.parser import SnortAlert, parse_alert
from app.services.notifier import get_telegram


class SnortWatcher:
    """
    Real-time watcher untuk file alert Snort.

    Fitur:
    - Tail file secara async (non-blocking)
    - Deteksi log rotation otomatis
    - Deduplikasi alert berdasarkan hash + cooldown window
    - Langsung kirim ke Telegram saat alert terdeteksi
    """

    def __init__(self) -> None:
        settings = get_settings()
        self._log_path: str = settings.SNORT_LOG_PATH
        self._poll_interval: float = settings.LOG_POLL_INTERVAL
        self._dedup_cooldown: int = settings.DEDUP_COOLDOWN

        # Dedup cache: {dedup_key: last_seen_timestamp}
        self._dedup_cache: dict[str, float] = {}
        self._dedup_cleanup_interval: int = 300  # bersihkan cache tiap 5 menit

        # State
        self._running: bool = False
        self._file_position: int = 0
        self._file_inode: Optional[int] = None
        self._alerts_sent: int = 0
        self._alerts_deduped: int = 0

    @property
    def stats(self) -> dict:
        """Statistik watcher saat ini."""
        return {
            "running": self._running,
            "log_path": self._log_path,
            "alerts_sent": self._alerts_sent,
            "alerts_deduped": self._alerts_deduped,
            "dedup_cache_size": len(self._dedup_cache),
        }

    def _is_duplicate(self, alert: SnortAlert) -> bool:
        """
        Cek apakah alert ini duplikat berdasarkan dedup key + cooldown.
        Return True jika alert yang sama sudah dikirim dalam window cooldown.
        """
        now = time.monotonic()
        last_seen = self._dedup_cache.get(alert.dedup_key)

        if last_seen is not None and (now - last_seen) < self._dedup_cooldown:
            self._alerts_deduped += 1
            return True

        # Update cache
        self._dedup_cache[alert.dedup_key] = now
        return False

    def _cleanup_dedup_cache(self) -> None:
        """Bersihkan entry dedup yang sudah expired."""
        now = time.monotonic()
        expired = [
            key
            for key, ts in self._dedup_cache.items()
            if (now - ts) > self._dedup_cooldown * 2
        ]
        for key in expired:
            del self._dedup_cache[key]
        if expired:
            logger.debug(f"Dedup cache cleanup: {len(expired)} entries dihapus")

    def _detect_rotation(self, filepath: Path) -> bool:
        """
        Deteksi apakah file log sudah di-rotate oleh Snort/logrotate.
        Tanda-tanda: inode berubah, atau ukuran file mengecil.
        """
        try:
            stat = filepath.stat()
            current_inode = stat.st_ino
            current_size = stat.st_size

            # File baru (inode berubah)
            if self._file_inode is not None and current_inode != self._file_inode:
                logger.info("🔄 Log rotation terdeteksi (inode berubah)")
                return True

            # File dikosongkan (truncate)
            if current_size < self._file_position:
                logger.info("🔄 Log rotation terdeteksi (file truncated)")
                return True

            self._file_inode = current_inode
            return False

        except FileNotFoundError:
            return True

    async def _process_line(self, line: str) -> None:
        """Parse satu baris log dan kirim ke Telegram jika valid."""
        alert = parse_alert(line)
        if alert is None:
            return

        # Cek duplikasi
        if self._is_duplicate(alert):
            logger.debug(
                f"⏭️ Duplikat: SID={alert.sid} src={alert.src_ip} "
                f"(cooldown {self._dedup_cooldown}s)"
            )
            return

        # Format dan kirim
        message = format_telegram_alert(alert)
        telegram = get_telegram()

        success = await telegram.send(message)
        if success:
            self._alerts_sent += 1
            logger.info(
                f"📨 Alert #{self._alerts_sent}: "
                f"[{alert.severity}] {alert.message} "
                f"({alert.src_ip} → {alert.target_port_str})"
            )
        else:
            logger.error(f"❌ Gagal kirim alert SID={alert.sid}")

    async def watch(self) -> None:
        """
        Loop utama — tail file Snort alert secara real-time.

        Flow:
        1. Tunggu file tersedia
        2. Seek ke akhir file (skip history)
        3. Polling baris baru setiap LOG_POLL_INTERVAL
        4. Deteksi log rotation → reset posisi
        5. Kirim alert baru ke Telegram
        """
        self._running = True
        filepath = Path(self._log_path)
        last_cleanup = time.monotonic()

        logger.info(f"👁️ Mulai watch: {self._log_path}")
        logger.info(f"   Poll interval: {self._poll_interval}s")
        logger.info(f"   Dedup cooldown: {self._dedup_cooldown}s")

        # ── Tunggu file tersedia ──────────────────────────────
        while self._running:
            if filepath.exists():
                break
            logger.warning(
                f"⏳ Menunggu file {self._log_path} tersedia..."
            )
            await asyncio.sleep(2.0)

        if not self._running:
            return

        # ── Inisialisasi — seek ke akhir ──────────────────────
        try:
            stat = filepath.stat()
            self._file_position = stat.st_size
            self._file_inode = stat.st_ino
            logger.info(
                f"📄 File ditemukan, skip ke posisi {self._file_position} bytes"
            )
        except OSError as e:
            logger.error(f"Gagal baca stat file: {e}")
            return

        # ── Polling loop ──────────────────────────────────────
        while self._running:
            try:
                # Deteksi rotation
                if self._detect_rotation(filepath):
                    self._file_position = 0
                    logger.info("📄 Reset posisi ke awal file")

                # Baca baris baru
                if filepath.exists():
                    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
                        f.seek(self._file_position)
                        new_lines = f.readlines()
                        self._file_position = f.tell()

                    # Proses setiap baris baru
                    for line in new_lines:
                        await self._process_line(line)

                # Periodic dedup cache cleanup
                now = time.monotonic()
                if now - last_cleanup > self._dedup_cleanup_interval:
                    self._cleanup_dedup_cache()
                    last_cleanup = now

            except PermissionError:
                logger.error(f"❌ Tidak punya akses baca ke {self._log_path}")
                await asyncio.sleep(5.0)
            except Exception as e:
                logger.error(f"❌ Error di watch loop: {e}")
                await asyncio.sleep(1.0)

            await asyncio.sleep(self._poll_interval)

        logger.info("🛑 Watcher dihentikan")

    def stop(self) -> None:
        """Hentikan watcher loop."""
        self._running = False
        logger.info("🛑 Stop signal diterima")


# ── Singleton ─────────────────────────────────────────────────
_watcher: Optional[SnortWatcher] = None


def get_watcher() -> SnortWatcher:
    """Singleton watcher instance."""
    global _watcher
    if _watcher is None:
        _watcher = SnortWatcher()
    return _watcher
