"""
Snort Log Parser — parsing baris alert format 'fast' dari Snort.

Format fast alert:
04/18-22:00:54.123456 [**] [1:1000001:1] ICMP PING DETECTED ... [**]
[Classification: ...] [Priority: 1] {ICMP} 192.168.1.100 -> 192.168.175.10
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from app.core.sanitizer import (
    sanitize_ip,
    sanitize_message,
    sanitize_port,
    sanitize_protocol,
    sanitize_raw_log,
    sanitize_sid,
)

# ── Regex pattern untuk Snort fast alert ──────────────────────
_FAST_RE = re.compile(
    r"^(\d{2}/\d{2}(?:/\d{2,4})?-\d{2}:\d{2}:\d{2}\.\d+)\s+"  # timestamp
    r"\[\*\*\]\s+\[(\d+):(\d+):(\d+)\]\s+"                       # gen:sid:rev
    r"(.+?)\s+\[\*\*\]\s*"                                        # message
    r"(?:\[Classification:\s*(.+?)\]\s*)?"                         # classification
    r"\[Priority:\s*(\d+)\]\s*"                                    # priority
    r"\{(\w+)\}\s+"                                                # protocol
    r"([\d.]+)(?::(\d+))?\s+->\s+"                                 # src_ip(:port)
    r"([\d.]+)(?::(\d+))?",                                        # dst_ip(:port)
    re.DOTALL,
)

# ── Mapping SID → kategori serangan ──────────────────────────
SID_CATEGORY: dict[int, str] = {
    1000001: "Reconnaissance",
    1000002: "Port Scanning",
    1000003: "Brute Force",
    1000004: "SQL Injection",
    1000005: "Cross-Site Scripting",
    1000006: "Denial of Service",
    1000007: "Path Traversal",
    1000008: "Brute Force",
}

# ── Mapping priority → severity ──────────────────────────────
PRIORITY_SEVERITY: dict[int, str] = {
    1: "CRITICAL",
    2: "HIGH",
    3: "MEDIUM",
    4: "LOW",
}


@dataclass(frozen=True, slots=True)
class SnortAlert:
    """Data class immutable untuk satu alert Snort yang sudah di-sanitasi."""

    timestamp: datetime
    sid: int
    rev: int
    message: str
    classification: Optional[str]
    priority: int
    severity: str
    category: str
    protocol: str
    src_ip: str
    src_port: Optional[int]
    dst_ip: str
    dst_port: Optional[int]
    raw_log: str
    dedup_key: str = field(repr=False)

    @property
    def is_critical(self) -> bool:
        return self.priority <= 2

    @property
    def target_port_str(self) -> str:
        """Format dst_ip:port atau dst_ip saja."""
        if self.dst_port:
            return f"{self.dst_ip}:{self.dst_port}"
        return self.dst_ip


def parse_alert(line: str) -> Optional[SnortAlert]:
    """
    Parse satu baris log Snort format fast.

    Semua field melalui sanitasi sebelum dikembalikan.
    Return None jika baris tidak valid atau gagal parsing.
    """
    stripped = line.strip()
    if not stripped:
        return None

    match = _FAST_RE.match(stripped)
    if match is None:
        return None

    (
        ts_raw,
        _gen_id,
        sid_raw,
        rev_raw,
        msg_raw,
        classification_raw,
        priority_raw,
        proto_raw,
        src_ip_raw,
        src_port_raw,
        dst_ip_raw,
        dst_port_raw,
    ) = match.groups()

    # ── Sanitasi setiap field ─────────────────────────────────
    sid = sanitize_sid(sid_raw)
    if sid is None:
        return None

    src_ip = sanitize_ip(src_ip_raw)
    dst_ip = sanitize_ip(dst_ip_raw)
    if src_ip is None or dst_ip is None:
        return None

    src_port = sanitize_port(src_port_raw)
    dst_port = sanitize_port(dst_port_raw)
    protocol = sanitize_protocol(proto_raw)
    message = sanitize_message(msg_raw)
    classification = sanitize_message(classification_raw) if classification_raw else None
    raw_log = sanitize_raw_log(stripped)

    rev = int(rev_raw)
    priority = min(max(int(priority_raw), 1), 4)
    severity = PRIORITY_SEVERITY.get(priority, "LOW")
    category = SID_CATEGORY.get(sid, "Unknown")

    # ── Parse timestamp ───────────────────────────────────────
    timestamp = _parse_timestamp(ts_raw)

    # ── Generate dedup key ────────────────────────────────────
    dedup_key = _make_dedup_key(sid, src_ip, dst_ip, dst_port)

    return SnortAlert(
        timestamp=timestamp,
        sid=sid,
        rev=rev,
        message=message,
        classification=classification,
        priority=priority,
        severity=severity,
        category=category,
        protocol=protocol,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        raw_log=raw_log,
        dedup_key=dedup_key,
    )


def _parse_timestamp(raw: str) -> datetime:
    """Parse berbagai format timestamp Snort."""
    year = datetime.now().year
    formats = [
        f"%Y/%m/%d-%H:%M:%S.%f",      # dengan tahun
        f"%m/%d-%H:%M:%S.%f",          # tanpa tahun (default snort)
        f"%m/%d/%y-%H:%M:%S.%f",       # tahun 2 digit
    ]
    for fmt in formats:
        try:
            ts_str = f"{year}/{raw}" if "/" not in raw[:5] or len(raw.split("/")[0]) == 2 else raw
            if fmt == f"%m/%d-%H:%M:%S.%f":
                ts_str = f"{raw}"
                dt = datetime.strptime(f"{year}/{ts_str}", f"%Y/{fmt}")
            else:
                dt = datetime.strptime(raw, fmt)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    # Fallback — gunakan waktu sekarang
    return datetime.now(timezone.utc)


def _make_dedup_key(sid: int, src_ip: str, dst_ip: str, dst_port: Optional[int]) -> str:
    """
    Generate hash untuk deduplikasi alert yang identik.
    Mencegah alert spam yang sama dikirim berulang.
    """
    raw = f"{sid}|{src_ip}|{dst_ip}|{dst_port or 0}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
