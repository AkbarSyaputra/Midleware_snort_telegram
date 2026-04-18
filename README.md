# 🛡️ IDS Snort Alert → Telegram Forwarder

Middleware ringan yang memantau file alert **Snort IDS** secara **real-time** dan mengirim notifikasi yang diformat dengan menarik ke **Telegram Bot**.

---

## 📁 Struktur Project

```
be_middleware/
├── app/
│   ├── __init__.py
│   ├── main.py                 # Entry point FastAPI (slim)
│   ├── config.py               # Settings dari .env
│   ├── api/                    # ── HTTP Layer ──
│   │   ├── __init__.py
│   │   └── routes.py           #    Endpoint: /, /health, /stats, /test-alert
│   ├── core/                   # ── Pure Utilities ──
│   │   ├── __init__.py
│   │   ├── sanitizer.py        #    Validasi IP, port, SID, escape HTML
│   │   └── formatter.py        #    Format pesan Telegram (rich HTML)
│   └── services/               # ── Business Logic + I/O ──
│       ├── __init__.py
│       ├── parser.py           #    Parse Snort fast alert format
│       ├── watcher.py          #    Tail file log real-time (async)
│       └── notifier.py         #    Kirim pesan ke Telegram (rate-limited)
├── rules/
│   └── local.rules             # Snort rules reference
├── tests/
│   ├── __init__.py
│   └── test_parser.py          # Unit tests parser
├── logs/                       # Application logs
│   └── .gitkeep
├── .env.example                # Template environment variables
├── .gitignore
├── requirements.txt            # Dependencies Python
└── README.md
```

### Prinsip Organisasi

| Folder        | Tanggung Jawab                          | Boleh I/O? |
|---------------|----------------------------------------|------------|
| `app/api/`    | HTTP endpoints (request/response)      | ❌          |
| `app/core/`   | Pure utilities, formatting, sanitasi   | ❌          |
| `app/services/` | Business logic, file I/O, network   | ✅          |

---

## 🚀 Quick Start

### 1. Setup Environment

```bash
# Copy dan edit environment variables
cp .env.example .env

# Isi TELEGRAM_BOT_TOKEN dan TELEGRAM_CHAT_ID
# Sesuaikan SNORT_LOG_PATH
```

### 2. Install Dependencies

```bash
python -m venv venv
source venv/bin/activate    # Linux/Mac
# venv\Scripts\activate     # Windows

pip install -r requirements.txt
```

### 3. Jalankan

```bash
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

### 4. Test Kirim Alert

```bash
# Via API
curl -X POST http://localhost:8000/test-alert

# Atau buka Swagger UI
# http://localhost:8000/docs → POST /test-alert
```

### 5. Jalankan Unit Test

```bash
pytest tests/ -v
```

---

## 📡 API Endpoints

| Method | Endpoint        | Deskripsi                          |
|--------|-----------------|------------------------------------|
| `GET`  | `/`             | Info service                       |
| `GET`  | `/health`       | Health check (watcher + Telegram)  |
| `GET`  | `/stats`        | Statistik alert yang diproses      |
| `POST` | `/test-alert`   | Kirim contoh alert ke Telegram     |
| `GET`  | `/docs`         | Swagger UI                         |
| `GET`  | `/redoc`        | ReDoc                              |

---

## 📨 Contoh Alert di Telegram

```
━━━━━━━━━━━━━━━━━━━━━━━━
🔴 ALERT KRITIS
🟥🟥🟥🟥🟥
━━━━━━━━━━━━━━━━━━━━━━━━

💉 SQL INJECTION DETECTED (CWE-89)

📋 Detail Serangan
├ SID       : 1000004
├ Rev       : 2
├ Kategori  : SQL Injection
├ Kelas     : Web Application Attack
└ Prioritas : 1 (CRITICAL)

🌐 Network Info
├ Sumber : 192.168.1.100:54321
├ Target : 192.168.175.10:80
└ Proto  : TCP

⏰ 18 Apr 2026 · 22:00:54 WIB
#SQLInjection #CWE89
━━━━━━━━━━━━━━━━━━━━━━━━
```

---

## 🔒 Fitur Keamanan & Performa

| Fitur                  | Detail                                                |
|------------------------|-------------------------------------------------------|
| **Input Sanitization** | Validasi IP, port, SID; escape HTML injection         |
| **Deduplikasi**        | Alert sama di-skip dalam cooldown window (30s)        |
| **Rate Limiting**      | Sliding window limiter → cegah Telegram flood ban     |
| **Retry + Backoff**    | Exponential backoff saat Telegram error/timeout       |
| **Log Rotation**       | Deteksi otomatis inode change / file truncate         |
| **Connection Reuse**   | Persistent HTTP client untuk kecepatan maksimal       |
| **Frozen Dataclass**   | Immutable + `__slots__` untuk efisiensi memori        |

---

## 📋 Supported Snort Rules (SID)

| SID       | Alert                    | Severity | Kategori              |
|-----------|--------------------------|----------|-----------------------|
| 1000001   | ICMP Ping Detection      | LOW      | Reconnaissance        |
| 1000002   | Port Scan (SYN)          | MEDIUM   | Port Scanning         |
| 1000003   | SSH Brute Force           | HIGH     | Brute Force           |
| 1000004   | SQL Injection (CWE-89)   | CRITICAL | SQL Injection         |
| 1000005   | XSS (CWE-79)            | CRITICAL | Cross-Site Scripting  |
| 1000006   | ICMP Flood (DoS)         | MEDIUM   | Denial of Service     |
| 1000007   | Path Traversal           | CRITICAL | Path Traversal        |
| 1000008   | FTP Brute Force           | HIGH     | Brute Force           |

---

## 🔔 Setup Telegram Bot

1. Buka [@BotFather](https://t.me/BotFather) di Telegram
2. `/newbot` → ikuti instruksi → dapatkan **token**
3. Kirim pesan ke bot → buka `https://api.telegram.org/bot<TOKEN>/getUpdates`
4. Cari `"chat":{"id": ...}` → itu **chat_id** kamu
5. Isi di `.env`:
   ```
   TELEGRAM_BOT_TOKEN=123456:ABC-xxx
   TELEGRAM_CHAT_ID=-100xxxxxxxxx
   ```

---

## 🏗️ Tech Stack

| Komponen         | Teknologi           |
|------------------|---------------------|
| Framework        | FastAPI + Uvicorn   |
| Parser           | Regex + Dataclass   |
| Notifikasi       | httpx (async HTTP)  |
| Sanitasi         | ipaddress + regex   |
| Logging          | Loguru              |
| Config           | pydantic-settings   |
| Testing          | pytest              |
