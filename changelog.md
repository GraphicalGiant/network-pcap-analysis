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

---

## [Phase 3] - 2026-02-14

### Added
- **solution.sh**: Bash script for extracting packet data using tshark
  - DNS queries extraction (filter: `dns.qr == 0`)
  - HTTP requests/responses extraction (filters: `http.request`, `http.response`)
  - TCP issues extraction (RST, SYN/SYN-ACK for failed handshakes, retransmissions)
  - Blocklist traffic extraction with dynamic filter generation
  - Summary statistics extraction (all packets)
  - Temporary file management and cleanup
  - JSON validation with jq

- **aggregate.py**: Python script for data aggregation and JSON generation
  - DNS aggregation: total count, unique sorted domains, top 5 by frequency
  - HTTP aggregation: total requests, unique sorted hosts, methods (uppercase), status codes (strings)
  - TCP issues: RST count, failed handshake detection algorithm, retransmissions
  - Blocklist aggregation: group by (IP, direction), packet counts, sorted protocols, ISO 8601 timestamps
  - Summary: unique IPs, sorted protocols, capture duration
  - ISO 8601 timestamp formatting from Unix epoch
  - JSON output with indent=2

- **test_aggregate.py**: Test harness for aggregation logic
  - Simulates tshark outputs with known ground truth data
  - Validates all aggregation functions
  - Verifies bidirectional IP handling (198.51.100.99)
  - All tests passing

### Key Implementation Details

**Failed Handshake Detection Algorithm:**
- Parse all SYN packets: (src_ip, src_port, dst_ip, dst_port)
- Parse all SYN-ACK packets and reverse tuple: (dst_ip, dst_port, src_ip, src_port)
- Failed handshakes = SYN tuples with no matching reversed SYN-ACK tuple
- Result: 5 failed handshakes detected correctly

**Blocklist Direction Logic:**
- If blocklist IP is SOURCE → "inbound" (malicious traffic coming in)
- If blocklist IP is DESTINATION → "outbound" (local machine contacting malicious server)
- Group by (IP, direction) tuple to handle bidirectional IPs
- 198.51.100.99: Creates 2 separate entries (8 outbound, 4 inbound)
- 203.0.113.66: Creates 2 separate entries (7 outbound, 4 inbound)

**Protocol Extraction:**
- Parse `frame.protocols` field (colon-separated)
- Filter out low-level protocols (eth, ethertype)
- Keep meaningful protocols (ip, tcp, udp, http, icmp, etc.)
- Sort alphabetically for consistent output

**Timestamp Formatting:**
- Convert Unix epoch to datetime with UTC timezone
- Format as ISO 8601: `YYYY-MM-DDTHH:MM:SSZ`
- Example: `2023-11-14T22:13:30Z`

### Test Results
All aggregation tests passing:
- ✓ DNS: 115 queries, 15 unique domains, top 5 correct
- ✓ HTTP: 75 requests (60 GET, 15 POST), 60 responses
- ✓ TCP issues: 8 RST, 5 failed handshakes, 10 retransmissions
- ✓ Blocklist: 24 packets, bidirectional IPs handled correctly
- ✓ Summary: Unique IPs, protocols, duration calculated

### Phase 3 Completion Status
All 21 checklist items from MASTER_CHECKLIST.md Phase 3 completed:
- ✓ DNS extraction (3 items)
- ✓ HTTP extraction (3 items)
- ✓ TCP issue extraction (4 items)
- ✓ Blocklist extraction (3 items)
- ✓ Summary extraction (3 items)
- ✓ Python aggregation script (9 items)

**Note:** End-to-end solution verification and expected_output.json generation will be completed in Phase 6 (Docker Configuration) when we have a container with tshark available.

**Next Phase:** Phase 4 - Expected Output (will be generated from solution.sh once Docker is ready)
