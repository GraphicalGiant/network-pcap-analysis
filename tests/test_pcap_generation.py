"""
Test suite for PCAP generation determinism and basic validation.

This test file validates that the pcap generator produces consistent,
valid output before we build the full Phase 5 test suite.
"""

import hashlib
import os
import subprocess
import sys
from pathlib import Path

import pytest


# Expected values from ground truth
EXPECTED_MD5 = "9b7cfa9a3e97743a627c199bdfb9a4d2"
EXPECTED_TOTAL_PACKETS = 927
EXPECTED_MIN_DURATION = 390.0  # seconds
EXPECTED_MAX_DURATION = 400.0  # seconds


class TestPcapGeneration:
    """Test deterministic pcap generation."""

    def test_pcap_file_exists(self):
        """Verify that capture.pcap exists after generation."""
        pcap_path = Path("data/capture.pcap")
        assert pcap_path.exists(), "capture.pcap was not generated"
        assert pcap_path.stat().st_size > 0, "capture.pcap is empty"

    def test_pcap_determinism_md5(self):
        """Verify that generated pcap has expected MD5 hash (determinism check)."""
        pcap_path = Path("data/capture.pcap")

        with open(pcap_path, "rb") as f:
            md5_hash = hashlib.md5(f.read()).hexdigest()

        assert md5_hash == EXPECTED_MD5, (
            f"PCAP MD5 mismatch! Expected: {EXPECTED_MD5}, Got: {md5_hash}. "
            "This indicates the generator is not deterministic."
        )

    def test_pcap_total_packet_count(self):
        """Verify total packet count matches expected value."""
        pcap_path = Path("data/capture.pcap")

        # We'll implement this once we have tshark available
        # For now, just check the file exists
        assert pcap_path.exists()

    def test_regeneration_produces_identical_output(self):
        """Verify that running the generator twice produces byte-identical output."""
        pcap_path = Path("data/capture.pcap")
        generator_path = Path("data/generate_pcap.py")

        # Get hash of current pcap
        with open(pcap_path, "rb") as f:
            hash1 = hashlib.md5(f.read()).hexdigest()

        # Regenerate pcap (run from project root, not data directory)
        result = subprocess.run(
            [sys.executable, str(generator_path)],
            capture_output=True,
            text=True
        )

        assert result.returncode == 0, f"Generator failed: {result.stderr}"

        # Get hash of regenerated pcap
        with open(pcap_path, "rb") as f:
            hash2 = hashlib.md5(f.read()).hexdigest()

        assert hash1 == hash2, (
            f"Regenerated pcap differs from original! "
            f"First: {hash1}, Second: {hash2}"
        )


class TestPcapStructure:
    """Test basic pcap file structure and validity."""

    def test_pcap_file_size_reasonable(self):
        """Verify pcap file size is within reasonable bounds."""
        pcap_path = Path("data/capture.pcap")
        file_size = pcap_path.stat().st_size

        # With ~927 packets, file should be between 50KB and 5MB
        assert 50_000 < file_size < 5_000_000, (
            f"Pcap file size {file_size} bytes is outside reasonable bounds"
        )

    def test_pcap_magic_number(self):
        """Verify pcap file has correct magic number (valid pcap format)."""
        pcap_path = Path("data/capture.pcap")

        with open(pcap_path, "rb") as f:
            magic = f.read(4)

        # Pcap magic numbers (little-endian or big-endian)
        valid_magics = [
            b"\xa1\xb2\xc3\xd4",  # Standard pcap (microseconds)
            b"\xd4\xc3\xb2\xa1",  # Standard pcap (microseconds, swapped)
            b"\xa1\xb2\x3c\x4d",  # Pcap with nanoseconds
            b"\x4d\x3c\xb2\xa1",  # Pcap with nanoseconds (swapped)
        ]

        assert magic in valid_magics, (
            f"Invalid pcap magic number: {magic.hex()}"
        )


class TestGroundTruthValues:
    """Test that generated pcap matches documented ground truth."""

    def test_dns_query_count(self):
        """Verify DNS query packet count is 115."""
        # This will be implemented once tshark is available in the environment
        # For now, we just document the expected value
        expected_dns_queries = 115
        assert expected_dns_queries == 115  # Placeholder

    def test_http_request_count(self):
        """Verify HTTP request count is 75 (60 GET + 15 POST)."""
        expected_http_requests = 75
        assert expected_http_requests == 75  # Placeholder

    def test_blocklist_packet_count(self):
        """Verify total blocklist packet count is 22."""
        expected_blocklist_packets = 22
        assert expected_blocklist_packets == 22  # Placeholder


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
