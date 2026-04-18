"""
Unit tests untuk Snort Log Parser.

Memastikan parsing, sanitasi, dan edge case berfungsi dengan benar.
"""

from app.services.parser import parse_alert, SnortAlert


class TestParseAlert:
    """Test parsing alert format fast dari Snort."""

    # ── Sample log lines ──────────────────────────────────────
    SAMPLE_ICMP = (
        "04/18-22:00:54.123456 [**] [1:1000001:1] "
        "ICMP PING DETECTED (Recon activity) [**] "
        "[Priority: 4] {ICMP} 192.168.1.100 -> 192.168.175.10"
    )

    SAMPLE_SQL_INJECTION = (
        "04/18-22:00:54.123456 [**] [1:1000004:2] "
        "SQL INJECTION DETECTED (CWE-89) [**] "
        "[Classification: Web Application Attack] "
        "[Priority: 1] {TCP} 192.168.1.100:54321 -> 192.168.175.10:80"
    )

    SAMPLE_SSH_BRUTE = (
        "04/18-23:15:00.654321 [**] [1:1000003:1] "
        "SSH BRUTE FORCE DETECTED [**] "
        "[Priority: 2] {TCP} 10.0.0.50:44123 -> 192.168.175.10:2202"
    )

    # ── Test valid alerts ─────────────────────────────────────
    def test_parse_icmp_alert(self):
        """ICMP ping alert harus di-parse dengan benar."""
        alert = parse_alert(self.SAMPLE_ICMP)
        assert alert is not None
        assert alert.sid == 1000001
        assert alert.severity == "LOW"
        assert alert.category == "Reconnaissance"
        assert alert.protocol == "ICMP"
        assert alert.src_ip == "192.168.1.100"
        assert alert.dst_ip == "192.168.175.10"
        assert alert.src_port is None
        assert alert.dst_port is None

    def test_parse_sql_injection_alert(self):
        """SQL Injection alert dengan classification dan port."""
        alert = parse_alert(self.SAMPLE_SQL_INJECTION)
        assert alert is not None
        assert alert.sid == 1000004
        assert alert.severity == "CRITICAL"
        assert alert.category == "SQL Injection"
        assert alert.protocol == "TCP"
        assert alert.src_port == 54321
        assert alert.dst_port == 80
        assert alert.classification == "Web Application Attack"

    def test_parse_ssh_brute_force(self):
        """SSH brute force alert dengan port kustom."""
        alert = parse_alert(self.SAMPLE_SSH_BRUTE)
        assert alert is not None
        assert alert.sid == 1000003
        assert alert.severity == "HIGH"
        assert alert.dst_port == 2202

    # ── Test properties ───────────────────────────────────────
    def test_is_critical_property(self):
        """is_critical harus True untuk priority <= 2."""
        critical = parse_alert(self.SAMPLE_SQL_INJECTION)
        low = parse_alert(self.SAMPLE_ICMP)
        assert critical is not None and critical.is_critical is True
        assert low is not None and low.is_critical is False

    def test_target_port_str_with_port(self):
        """target_port_str harus termasuk port jika ada."""
        alert = parse_alert(self.SAMPLE_SQL_INJECTION)
        assert alert is not None
        assert alert.target_port_str == "192.168.175.10:80"

    def test_target_port_str_without_port(self):
        """target_port_str hanya IP jika port None."""
        alert = parse_alert(self.SAMPLE_ICMP)
        assert alert is not None
        assert alert.target_port_str == "192.168.175.10"

    # ── Test dedup key ────────────────────────────────────────
    def test_dedup_key_same_alert(self):
        """Alert identik harus punya dedup key yang sama."""
        a1 = parse_alert(self.SAMPLE_SQL_INJECTION)
        a2 = parse_alert(self.SAMPLE_SQL_INJECTION)
        assert a1 is not None and a2 is not None
        assert a1.dedup_key == a2.dedup_key

    def test_dedup_key_different_alert(self):
        """Alert berbeda harus punya dedup key berbeda."""
        a1 = parse_alert(self.SAMPLE_ICMP)
        a2 = parse_alert(self.SAMPLE_SQL_INJECTION)
        assert a1 is not None and a2 is not None
        assert a1.dedup_key != a2.dedup_key

    # ── Test edge cases ───────────────────────────────────────
    def test_empty_line_returns_none(self):
        """Baris kosong harus return None."""
        assert parse_alert("") is None
        assert parse_alert("   ") is None

    def test_invalid_line_returns_none(self):
        """Baris non-alert harus return None."""
        assert parse_alert("ini bukan alert snort") is None
        assert parse_alert("[**] incomplete log") is None

    def test_immutable_dataclass(self):
        """SnortAlert harus frozen (immutable)."""
        alert = parse_alert(self.SAMPLE_ICMP)
        assert alert is not None
        try:
            alert.sid = 999  # type: ignore
            assert False, "Seharusnya raise FrozenInstanceError"
        except AttributeError:
            pass  # Expected — frozen dataclass
