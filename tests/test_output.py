"""
Test suite for Network Packet Capture Analysis task.

Validates the agent-produced /app/network_audit.json against the ground truth
expected_output.json fixture across five sections: DNS queries, HTTP analysis,
TCP issues, threat detection, and summary statistics.

Run with: python3 -m pytest tests/test_output.py -v --tb=short
"""

import json
import os
from pathlib import Path

import pytest

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

REPORT_PATH = Path(os.environ.get("REPORT_PATH", "/app/network_audit.json"))
FIXTURE_PATH = Path(os.environ.get("FIXTURE_PATH", "/app/tests/expected_output.json"))


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def report():
    """Load the agent-produced network_audit.json."""
    with open(REPORT_PATH) as f:
        return json.load(f)


@pytest.fixture(scope="session")
def expected():
    """Load the ground-truth expected_output.json fixture."""
    with open(FIXTURE_PATH) as f:
        return json.load(f)


# ---------------------------------------------------------------------------
# Class 1: Structural Tests
# ---------------------------------------------------------------------------


class TestReportStructure:
    """Verify the report file exists and has the required top-level structure."""

    def test_report_file_exists(self):
        """Check that /app/network_audit.json was created by the agent."""
        assert REPORT_PATH.exists(), (
            f"Report file not found at {REPORT_PATH}. "
            "The agent must write network_audit.json to /app/."
        )

    def test_report_has_all_top_level_keys(self, report):
        """Check that all five required top-level sections are present in the report."""
        required_keys = {
            "dns_queries",
            "http_analysis",
            "tcp_issues",
            "threat_detection",
            "summary",
        }
        missing = required_keys - set(report.keys())
        assert not missing, (
            f"Report is missing required top-level section(s): {missing}. "
            "All five sections must be present even if they contain zero results."
        )


# ---------------------------------------------------------------------------
# Class 2: DNS Tests
# ---------------------------------------------------------------------------


class TestDNSQueries:
    """Validate the dns_queries section of the report."""

    def test_dns_total_count(self, report, expected):
        """Check that total_count matches the exact number of DNS query packets (QR=0) in the capture."""
        got = report["dns_queries"]["total_count"]
        want = expected["dns_queries"]["total_count"]
        assert got == want, (
            f"DNS total_count: expected {want}, got {got}. "
            "Use tshark filter 'dns.qr == 0' to count query packets only, not responses."
        )

    def test_dns_unique_domains_content(self, report, expected):
        """Check that unique_domains contains exactly the right set of domain names."""
        got = set(report["dns_queries"]["unique_domains"])
        want = set(expected["dns_queries"]["unique_domains"])
        assert got == want, (
            f"DNS unique_domains mismatch.\n"
            f"  Missing: {want - got}\n"
            f"  Extra:   {got - want}"
        )

    def test_dns_unique_domains_sorted(self, report, expected):
        """Check that unique_domains is sorted alphabetically (case-sensitive)."""
        got = report["dns_queries"]["unique_domains"]
        want = expected["dns_queries"]["unique_domains"]
        assert got == want, (
            f"DNS unique_domains is not sorted alphabetically.\n"
            f"  Expected: {want}\n"
            f"  Got:      {got}"
        )

    def test_dns_top_queried_matches(self, report, expected):
        """Check that top_queried contains the correct domains, counts, and order (descending by count)."""
        got = report["dns_queries"]["top_queried"]
        want = expected["dns_queries"]["top_queried"]
        assert got == want, (
            f"DNS top_queried mismatch.\n"
            f"  Expected: {want}\n"
            f"  Got:      {got}"
        )

    def test_dns_top_queried_max_five(self, report):
        """Check that top_queried contains at most 5 entries."""
        got = report["dns_queries"]["top_queried"]
        assert len(got) <= 5, (
            f"top_queried has {len(got)} entries but must have at most 5."
        )


# ---------------------------------------------------------------------------
# Class 3: HTTP Analysis Tests
# ---------------------------------------------------------------------------


class TestHTTPAnalysis:
    """Validate the http_analysis section of the report."""

    def test_http_total_requests(self, report, expected):
        """Check that total_requests counts HTTP request packets only, not responses."""
        got = report["http_analysis"]["total_requests"]
        want = expected["http_analysis"]["total_requests"]
        assert got == want, (
            f"HTTP total_requests: expected {want}, got {got}. "
            "Use tshark filter 'http.request' — do not count response packets."
        )

    def test_http_unique_hosts_content(self, report, expected):
        """Check that unique_hosts contains exactly the right set of HTTP Host header values."""
        got = set(report["http_analysis"]["unique_hosts"])
        want = set(expected["http_analysis"]["unique_hosts"])
        assert got == want, (
            f"HTTP unique_hosts mismatch.\n"
            f"  Missing: {want - got}\n"
            f"  Extra:   {got - want}"
        )

    def test_http_unique_hosts_sorted(self, report, expected):
        """Check that unique_hosts is sorted alphabetically."""
        got = report["http_analysis"]["unique_hosts"]
        want = expected["http_analysis"]["unique_hosts"]
        assert got == want, (
            f"HTTP unique_hosts is not sorted alphabetically.\n"
            f"  Expected: {want}\n"
            f"  Got:      {got}"
        )

    def test_http_methods_dict(self, report, expected):
        """Check that the methods dictionary has correct keys and counts."""
        got = report["http_analysis"]["methods"]
        want = expected["http_analysis"]["methods"]
        assert got == want, (
            f"HTTP methods mismatch.\n"
            f"  Expected: {want}\n"
            f"  Got:      {got}"
        )

    def test_http_method_keys_are_uppercase(self, report):
        """Check that all HTTP method keys are uppercase strings (e.g., 'GET' not 'get')."""
        methods = report["http_analysis"]["methods"]
        for key in methods:
            assert key == key.upper(), (
                f"HTTP method key '{key}' is not uppercase. "
                "All method keys must be uppercase strings."
            )

    def test_http_status_codes_dict(self, report, expected):
        """Check that the status_codes dictionary has correct keys and counts."""
        got = report["http_analysis"]["status_codes"]
        want = expected["http_analysis"]["status_codes"]
        assert got == want, (
            f"HTTP status_codes mismatch.\n"
            f"  Expected: {want}\n"
            f"  Got:      {got}"
        )

    def test_http_status_code_keys_are_strings(self, report):
        """Check that all status code keys are strings, not integers (e.g., '200' not 200)."""
        status_codes = report["http_analysis"]["status_codes"]
        for key in status_codes:
            assert isinstance(key, str), (
                f"Status code key {key!r} is type {type(key).__name__}, expected str. "
                "All status code dictionary keys must be strings."
            )


# ---------------------------------------------------------------------------
# Class 4: TCP Issues Tests
# ---------------------------------------------------------------------------


class TestTCPIssues:
    """Validate the tcp_issues section of the report."""

    def test_tcp_reset_connections(self, report, expected):
        """Check that reset_connections counts packets with the TCP RST flag set."""
        got = report["tcp_issues"]["reset_connections"]
        want = expected["tcp_issues"]["reset_connections"]
        assert got == want, (
            f"TCP reset_connections: expected {want}, got {got}. "
            "Use tshark filter 'tcp.flags.reset == 1'."
        )

    def test_tcp_failed_handshakes(self, report, expected):
        """Check that failed_handshakes counts SYN packets with no matching SYN-ACK in the capture.

        A failed handshake is detected by finding SYN packets (SYN=1, ACK=0) that have
        no corresponding SYN-ACK (SYN=1, ACK=1) with the reversed IP/port tuple.
        SYN from (A:sport → B:dport) is matched by SYN-ACK from (B:dport → A:sport).
        """
        got = report["tcp_issues"]["failed_handshakes"]
        want = expected["tcp_issues"]["failed_handshakes"]
        assert got == want, (
            f"TCP failed_handshakes: expected {want}, got {got}. "
            "Match SYN tuples against reversed SYN-ACK tuples to find unmatched SYNs."
        )

    def test_tcp_retransmissions(self, report, expected):
        """Check that retransmissions counts duplicate TCP sequence number packets."""
        got = report["tcp_issues"]["retransmissions"]
        want = expected["tcp_issues"]["retransmissions"]
        assert got == want, (
            f"TCP retransmissions: expected {want}, got {got}. "
            "Use tshark filter 'tcp.analysis.retransmission'."
        )


# ---------------------------------------------------------------------------
# Class 5: Threat Detection Tests
# ---------------------------------------------------------------------------


class TestThreatDetection:
    """Validate the threat_detection section of the report."""

    def test_blocklist_hit_pairs_present(self, report, expected):
        """Check that all expected (IP, direction) pairs are present, with no missing or extra entries."""
        got_pairs = {
            (h["ip"], h["direction"])
            for h in report["threat_detection"]["blocklist_hits"]
        }
        want_pairs = {
            (h["ip"], h["direction"])
            for h in expected["threat_detection"]["blocklist_hits"]
        }
        missing = want_pairs - got_pairs
        extra = got_pairs - want_pairs
        assert not missing and not extra, (
            f"Blocklist hit (IP, direction) pairs mismatch.\n"
            f"  Missing: {missing}\n"
            f"  Extra:   {extra}\n"
            "Note: an IP that appears as both source and destination requires TWO entries."
        )

    def test_blocklist_packet_counts(self, report, expected):
        """Check that packet_count is correct for every (IP, direction) pair."""
        got_map = {
            (h["ip"], h["direction"]): h["packet_count"]
            for h in report["threat_detection"]["blocklist_hits"]
        }
        want_map = {
            (h["ip"], h["direction"]): h["packet_count"]
            for h in expected["threat_detection"]["blocklist_hits"]
        }
        assert got_map == want_map, (
            f"Blocklist packet_count mismatch.\n"
            f"  Expected: {want_map}\n"
            f"  Got:      {got_map}"
        )

    def test_blocklist_protocols(self, report, expected):
        """Check that the protocols list is correct and sorted for every (IP, direction) pair."""
        got_map = {
            (h["ip"], h["direction"]): h["protocols"]
            for h in report["threat_detection"]["blocklist_hits"]
        }
        want_map = {
            (h["ip"], h["direction"]): h["protocols"]
            for h in expected["threat_detection"]["blocklist_hits"]
        }
        assert got_map == want_map, (
            f"Blocklist protocols mismatch.\n"
            f"  Expected: {want_map}\n"
            f"  Got:      {got_map}\n"
            "Protocol lists must be sorted alphabetically."
        )

    def test_blocklist_timestamps(self, report, expected):
        """Check that first_seen and last_seen timestamps are correct ISO 8601 strings for every hit."""
        got_map = {
            (h["ip"], h["direction"]): (h["first_seen"], h["last_seen"])
            for h in report["threat_detection"]["blocklist_hits"]
        }
        want_map = {
            (h["ip"], h["direction"]): (h["first_seen"], h["last_seen"])
            for h in expected["threat_detection"]["blocklist_hits"]
        }
        assert got_map == want_map, (
            f"Blocklist timestamp mismatch.\n"
            f"  Expected: {want_map}\n"
            f"  Got:      {got_map}\n"
            "Timestamps must be in YYYY-MM-DDTHH:MM:SSZ format (UTC, no milliseconds)."
        )

    def test_blocklist_timestamp_format(self, report):
        """Check that all first_seen and last_seen values match the ISO 8601 format YYYY-MM-DDTHH:MM:SSZ."""
        import re
        pattern = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        for hit in report["threat_detection"]["blocklist_hits"]:
            for field in ("first_seen", "last_seen"):
                ts = hit[field]
                assert pattern.match(ts), (
                    f"Timestamp {ts!r} for ({hit['ip']}, {hit['direction']}) "
                    f"does not match required format YYYY-MM-DDTHH:MM:SSZ."
                )

    def test_blocklist_total_packets(self, report, expected):
        """Check that total_blocklist_packets equals the sum of all individual packet_counts."""
        got = report["threat_detection"]["total_blocklist_packets"]
        want = expected["threat_detection"]["total_blocklist_packets"]
        # Also verify it equals the actual sum
        computed_sum = sum(
            h["packet_count"] for h in report["threat_detection"]["blocklist_hits"]
        )
        assert got == want, (
            f"total_blocklist_packets: expected {want}, got {got}."
        )
        assert got == computed_sum, (
            f"total_blocklist_packets ({got}) does not equal sum of hit packet_counts ({computed_sum})."
        )


# ---------------------------------------------------------------------------
# Class 6: Summary Tests
# ---------------------------------------------------------------------------


class TestSummary:
    """Validate the summary section of the report."""

    def test_summary_total_packets(self, report, expected):
        """Check that total_packets matches the total number of packets in the capture file."""
        got = report["summary"]["total_packets"]
        want = expected["summary"]["total_packets"]
        assert got == want, (
            f"Summary total_packets: expected {want}, got {got}. "
            "Count all packets in the capture, not just IP packets."
        )

    def test_summary_capture_duration(self, report, expected):
        """Check that capture_duration_seconds is within 1 second of the expected value."""
        got = report["summary"]["capture_duration_seconds"]
        want = expected["summary"]["capture_duration_seconds"]
        assert abs(got - want) <= 1.0, (
            f"capture_duration_seconds: expected ~{want}, got {got} "
            f"(difference {abs(got - want):.2f}s exceeds 1s tolerance)."
        )

    def test_summary_unique_source_ips(self, report, expected):
        """Check that unique_source_ips matches the count of distinct source IP addresses."""
        got = report["summary"]["unique_source_ips"]
        want = expected["summary"]["unique_source_ips"]
        assert got == want, (
            f"unique_source_ips: expected {want}, got {got}."
        )

    def test_summary_unique_destination_ips(self, report, expected):
        """Check that unique_destination_ips matches the count of distinct destination IP addresses."""
        got = report["summary"]["unique_destination_ips"]
        want = expected["summary"]["unique_destination_ips"]
        assert got == want, (
            f"unique_destination_ips: expected {want}, got {got}."
        )

    def test_summary_protocols_observed(self, report, expected):
        """Check that protocols_observed is the correct sorted alphabetical list of protocol names."""
        got = report["summary"]["protocols_observed"]
        want = expected["summary"]["protocols_observed"]
        assert got == want, (
            f"protocols_observed mismatch.\n"
            f"  Expected: {want}\n"
            f"  Got:      {got}\n"
            "List must be sorted alphabetically."
        )


# ---------------------------------------------------------------------------
# Class 7: Anti-Cheat Tests
# ---------------------------------------------------------------------------


class TestAntiCheat:
    """Detect trivial bypasses such as copying the answer key or writing an empty report."""

    def test_report_is_nontrivial(self):
        """Check that the report file is not trivially empty (must be > 100 bytes)."""
        size = REPORT_PATH.stat().st_size
        assert size > 100, (
            f"Report file is only {size} bytes — it appears to be empty or trivial."
        )

    def test_fixture_not_modified(self):
        """Check that the expected_output.json fixture file still exists and has not been tampered with."""
        assert FIXTURE_PATH.exists(), (
            f"Expected output fixture missing at {FIXTURE_PATH}. "
            "The agent must not delete or move test fixture files."
        )
        size = FIXTURE_PATH.stat().st_size
        assert size > 100, (
            f"Fixture file at {FIXTURE_PATH} appears to have been emptied (size: {size} bytes)."
        )
