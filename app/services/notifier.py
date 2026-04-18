"""
Telegram Bot Client — kirim pesan ke Telegram dengan:
- Rate limiting (mencegah flood ban dari Telegram API)
- Retry otomatis dengan exponential backoff
- Antrian async untuk kecepatan maksimal
"""

from __future__ import annotations

import asyncio
import time
from typing import Optional

import httpx
from loguru import logger

from app.config import get_settings

# ── Konstanta Telegram API ────────────────────────────────────
_API_BASE = "https://api.telegram.org/bot{token}"
_SEND_MESSAGE = "/sendMessage"
_MAX_MESSAGE_LENGTH = 4096
_RETRY_BASE_DELAY = 1.0
_MAX_RETRIES = 3


class TelegramSender:
    """
    Async Telegram message sender dengan rate limiting
    dan retry otomatis.
    """

    def __init__(self) -> None:
        settings = get_settings()
        self._token: str = settings.TELEGRAM_BOT_TOKEN
        self._chat_id: str = settings.TELEGRAM_CHAT_ID
        self._rate_limit: int = settings.TELEGRAM_RATE_LIMIT
        self._base_url: str = _API_BASE.format(token=self._token)

        # Rate limiter — sliding window sederhana
        self._timestamps: list[float] = []
        self._lock = asyncio.Lock()

        # Persistent HTTP client (koneksi reuse)
        self._client: Optional[httpx.AsyncClient] = None

    @property
    def is_configured(self) -> bool:
        """Cek apakah token dan chat_id sudah diisi."""
        return bool(self._token) and bool(self._chat_id)

    async def _get_client(self) -> httpx.AsyncClient:
        """Lazy-init HTTP client — reuse koneksi TCP."""
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(10.0, connect=5.0),
                limits=httpx.Limits(
                    max_connections=10,
                    max_keepalive_connections=5,
                ),
            )
        return self._client

    async def _rate_limit_wait(self) -> None:
        """
        Simple sliding window rate limiter.
        Memastikan tidak mengirim lebih dari _rate_limit pesan per detik.
        """
        async with self._lock:
            now = time.monotonic()
            # Bersihkan timestamp yang sudah > 1 detik
            self._timestamps = [
                ts for ts in self._timestamps if now - ts < 1.0
            ]
            if len(self._timestamps) >= self._rate_limit:
                # Tunggu hingga slot tersedia
                wait_time = 1.0 - (now - self._timestamps[0])
                if wait_time > 0:
                    await asyncio.sleep(wait_time)
            self._timestamps.append(time.monotonic())

    async def send(self, text: str, parse_mode: str = "HTML") -> bool:
        """
        Kirim pesan ke Telegram dengan rate limiting dan retry.

        Args:
            text: Isi pesan (HTML atau plain text)
            parse_mode: "HTML" atau "MarkdownV2"

        Returns:
            True jika berhasil, False jika semua retry gagal.
        """
        if not self.is_configured:
            logger.warning("Telegram belum dikonfigurasi (token/chat_id kosong)")
            return False

        # Potong pesan yang terlalu panjang
        if len(text) > _MAX_MESSAGE_LENGTH:
            text = text[:_MAX_MESSAGE_LENGTH - 20] + "\n\n⚠️ <i>Terpotong</i>"

        payload = {
            "chat_id": self._chat_id,
            "text": text,
            "parse_mode": parse_mode,
            "disable_web_page_preview": True,
        }

        for attempt in range(1, _MAX_RETRIES + 1):
            try:
                # Rate limit sebelum kirim
                await self._rate_limit_wait()

                client = await self._get_client()
                response = await client.post(
                    f"{self._base_url}{_SEND_MESSAGE}",
                    json=payload,
                )

                if response.status_code == 200:
                    logger.debug(f"✅ Telegram terkirim (attempt {attempt})")
                    return True

                # Handle rate limit dari Telegram (429)
                if response.status_code == 429:
                    retry_after = response.json().get("parameters", {}).get(
                        "retry_after", 5
                    )
                    logger.warning(
                        f"⏳ Telegram rate limited, tunggu {retry_after}s"
                    )
                    await asyncio.sleep(retry_after)
                    continue

                logger.warning(
                    f"Telegram HTTP {response.status_code}: "
                    f"{response.text[:200]}"
                )

            except httpx.TimeoutException:
                logger.warning(f"Telegram timeout (attempt {attempt})")
            except httpx.ConnectError:
                logger.warning(f"Telegram connect error (attempt {attempt})")
            except Exception as e:
                logger.error(f"Telegram unexpected error: {e}")

            # Exponential backoff sebelum retry
            if attempt < _MAX_RETRIES:
                delay = _RETRY_BASE_DELAY * (2 ** (attempt - 1))
                await asyncio.sleep(delay)

        logger.error(f"❌ Semua {_MAX_RETRIES} retry gagal mengirim ke Telegram")
        return False

    async def close(self) -> None:
        """Tutup HTTP client saat shutdown."""
        if self._client and not self._client.is_closed:
            await self._client.aclose()
            logger.debug("Telegram HTTP client ditutup")


# ── Singleton instance ────────────────────────────────────────
_sender: Optional[TelegramSender] = None


def get_telegram() -> TelegramSender:
    """Singleton — satu instance untuk seluruh app."""
    global _sender
    if _sender is None:
        _sender = TelegramSender()
    return _sender
