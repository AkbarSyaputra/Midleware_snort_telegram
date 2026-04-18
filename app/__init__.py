"""
IDS Snort Alert → Telegram Forwarder

Struktur:
    app/
    ├── api/          → HTTP endpoints (FastAPI routes)
    ├── core/         → Pure utilities (sanitizer, formatter)
    ├── services/     → Business logic + I/O (parser, watcher, notifier)
    ├── config.py     → Settings dari .env
    └── main.py       → Entry point FastAPI
"""
