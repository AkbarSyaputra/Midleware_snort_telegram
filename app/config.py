"""
Konfigurasi aplikasi — dimuat dari file .env
"""

from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Settings minimal untuk Snort → Telegram forwarder."""

    # ── Telegram ──────────────────────────────────────────────
    TELEGRAM_BOT_TOKEN: str = ""
    TELEGRAM_CHAT_ID: str = ""

    # ── Snort ─────────────────────────────────────────────────
    SNORT_LOG_PATH: str = "/var/log/snort/alert"

    # ── Performa ──────────────────────────────────────────────
    LOG_POLL_INTERVAL: float = 0.5
    TELEGRAM_RATE_LIMIT: int = 20
    DEDUP_COOLDOWN: int = 30

    # ── App ───────────────────────────────────────────────────
    APP_NAME: str = "IDS Snort Alert Monitor"
    DEBUG: bool = False

    model_config = {
        "env_file": ".env",
        "env_file_encoding": "utf-8",
        "case_sensitive": True,
    }


# Singleton — satu instance untuk seluruh app
_settings: Settings | None = None


def get_settings() -> Settings:
    """Lazy-load settings satu kali."""
    global _settings
    if _settings is None:
        _settings = Settings()
    return _settings
