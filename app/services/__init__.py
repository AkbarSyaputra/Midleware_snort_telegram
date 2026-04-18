"""
Services — Business logic & I/O layer.

Module:
    parser   : Parsing log Snort format fast
    watcher  : Real-time file tail + deduplikasi
    notifier : Kirim pesan ke Telegram (rate-limited)
"""

from app.services.parser import SnortAlert, parse_alert  # noqa: F401
from app.services.watcher import SnortWatcher, get_watcher  # noqa: F401
from app.services.notifier import TelegramSender, get_telegram  # noqa: F401
