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

---

## [Phase 2] - 2026-02-14

### Added
- **data/blocklist.txt**: Blocklist file with 3 known-malicious IP addresses
  - 203.0.113.66
  - 198.51.100.99 (bidirectional edge case)
  - 192.0.2.42
  - Includes trailing newline (common edge case for parsing)

- **verify_blocklist.py**: Verification script to confirm all blocklist IPs appear in pcap
  - Verified all 3 IPs present in generated traffic
  - Confirmed 198.51.100.99 appears as BOTH source (4 packets) and destination (8 packets)
  - Confirmed 203.0.113.66 also bidirectional (4 inbound, 7 outbound)
  - Total blocklist traffic: 24 packets

### Changed
- **data/GROUND_TRUTH.md**: Updated blocklist packet counts based on verification
  - Total blocklist packets: 24 (includes cross-category overlaps)
  - 203.0.113.66: 11 packets total (7 outbound, 4 inbound)
  - 198.51.100.99: 12 packets total (8 outbound, 4 inbound) - CRITICAL EDGE CASE
  - 192.0.2.42: 1 packet (failed handshake, cross-category overlap)

### Verification Results
- [OK] All 3 blocklist IPs appear in pcap traffic
- [OK] 198.51.100.99 is bidirectional (critical edge case verified)
- [OK] Cross-category overlaps confirmed (RST from blocklist, failed handshake to blocklist)

### Phase 2 Completion Status
All 4 checklist items from MASTER_CHECKLIST.md Phase 2 completed:
- ✓ Created blocklist.txt with 3 IPs
- ✓ Added trailing newline
- ✓ Verified all IPs appear in pcap
- ✓ Verified 198.51.100.99 bidirectional behavior

**Next Phase:** Phase 3 - Reference Solution
