# Changelog

All notable changes to the Network Packet Capture Analysis task will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

---

## [Phase 1] - 2026-02-14

### Added
- **data/generate_pcap.py**: Deterministic PCAP generator using Scapy 2.5.0
  - Generates 927 packets across 5 categories
  - Fixed random seed (42) ensures byte-identical output on every run
  - DNS traffic: 115 queries + responses (222 packets total)
  - HTTP traffic: 75 requests (60 GET, 15 POST) with TCP handshakes (360 packets total)
  - TCP issues: 8 RST packets, 5 failed handshakes, 10 retransmissions (28 packets total)
  - Blocklist traffic: 22 packets involving 3 malicious IPs with bidirectional edge case
  - Background noise: 40 TCP sessions, 10 ICMP pairs, 15 TLS sessions (295 packets total)

- **data/capture.pcap**: Generated deterministic network packet capture
  - MD5: 9b7cfa9a3e97743a627c199bdfb9a4d2
  - Total packets: 927
  - Capture duration: ~396.94 seconds

- **data/GROUND_TRUTH.md**: Comprehensive documentation of all expected values
  - Exact packet counts for every category
  - DNS query frequencies and top 5 domains
  - HTTP request/response breakdown
  - Blocklist traffic details including bidirectional edge case (198.51.100.99)
  - All values needed for Phase 5 test suite creation

- **tests/test_pcap_generation.py**: Determinism validation test suite
  - 9 test cases covering generation determinism, file validity, and structure
  - Verifies MD5 hash consistency across multiple runs
  - Validates PCAP file format and magic number
  - All tests passing

- **Project infrastructure**:
  - Virtual environment (.venv) with uv
  - Dependencies: scapy==2.5.0, pytest
  - Git repository initialized with feature branch

### Technical Notes
- Random seed = 42 ensures full determinism
- Packet timestamps strictly monotonically increasing
- Bidirectional blocklist edge case: 198.51.100.99 appears as BOTH source (inbound) and destination (outbound)
- HTTP response count (60) intentionally ≠ request count (75) to test agent logic
- Top 5 DNS domains have no tie at 5th position (10 queries for reddit.com)
- Cross-category overlaps: RST from blocklist IP, failed handshake to blocklist IP

### Phase 1 Completion Status
All 33 checklist items from MASTER_CHECKLIST.md Phase 1 completed:
- ✓ Setup (4 items)
- ✓ DNS packet generation (5 items)
- ✓ HTTP packet generation (5 items)
- ✓ TCP issue packet generation (5 items)
- ✓ Blocklist traffic generation (5 items)
- ✓ Background noise generation (3 items)
- ✓ Final assembly (4 items)
- ✓ Determinism verification (2 items)

**Next Phase:** Phase 2 - Blocklist File
