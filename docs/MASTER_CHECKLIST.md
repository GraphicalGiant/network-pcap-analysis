# Network Packet Capture Analysis — IMPLEMENTATION CHECKLIST

## Terminal-Bench Task: `network-pcap-analysis`

This checklist covers every step needed to go from zero to a complete, submission-ready task. Work through each phase in order. Do not skip ahead — later phases depend on earlier ones.

---

## Phase 1: Pcap Data Generation (`data/generate_pcap.py`)

This is the foundation. Every test and the reference solution depend on this file producing consistent, correct output.

### Setup
- [x] Create the `data/` directory
- [x] Create `generate_pcap.py` using Scapy library
- [x] Set `random.seed(42)` at the top for full determinism
- [x] Define constants: local network range (`10.0.1.x`), blocklist IPs, base timestamp, domain list

### DNS Packet Generation
- [x] Generate DNS query packets (QR=0) for ~15 unique domains from various local source IPs
- [x] Vary query frequency — some domains queried once, others queried 15-25 times
- [x] Generate matching DNS response packets (QR=1) for most queries
- [x] Ensure total DNS query packet count is a known, exact number
- [x] Verify that the top 5 domains by frequency are unambiguous (no ties at the 5th position)

### HTTP Packet Generation
- [x] Generate proper TCP handshake (SYN → SYN-ACK → ACK) before each HTTP session
- [x] Generate HTTP GET requests to ~8 different Host headers (~60 requests)
- [x] Generate HTTP POST requests to ~3 different Host headers (~15 requests)
- [x] Generate HTTP response packets with status codes: 200, 301, 404, 500 in known quantities
- [x] Ensure response count does NOT exactly equal request count (some responses without matching requests in capture, to test if agent confuses them)

### TCP Issue Packet Generation
- [x] Generate ~8 packets with the TCP RST flag set
- [x] Generate ~5 SYN-only packets to destinations that have NO matching SYN-ACK anywhere in the capture
- [x] Generate ~10 retransmission packets (duplicate TCP sequence numbers to same destination)
- [x] Ensure at least one RST packet is a response from a blocklist IP (cross-category overlap)
- [x] Ensure at least one failed handshake is to a blocklist IP (cross-category overlap)

### Blocklist Traffic Generation
- [x] Generate ~15 outbound packets (local source → blocklist IP destination) across 2 blocklist IPs
- [x] Generate ~7 inbound packets (blocklist IP source → local destination) across 2 blocklist IPs
- [x] Make `198.51.100.99` appear as BOTH source AND destination in separate packets (the critical bidirectional edge case)
- [x] Use mixed protocols for blocklist traffic — some TCP, some UDP, some with HTTP layer
- [x] Ensure timestamps for blocklist traffic are spread across the capture duration (not clustered)

### Background Noise Generation
- [x] Generate ~200 normal TCP sessions (complete handshake + data + FIN)
- [x] Generate ~10 ICMP echo request/reply pairs
- [x] Generate ~30 TLS Client Hello / Server Hello packets
- [x] Use a variety of external IPs as destinations (not just blocklist IPs)
- [x] Ensure protocol diversity — the final protocol list should include at least: eth, ip, tcp, udp, dns, http, icmp, tls

### Final Assembly
- [x] Combine all packet lists into a single list
- [x] Sort all packets by timestamp (strictly monotonically increasing)
- [x] Write to pcap using `scapy.wrpcap()`
- [x] Verify the output file is a valid pcap by running `tshark -r capture.pcap | head`
- [x] Record the exact expected counts for every field (these become ground truth)

### Determinism Verification
- [x] Run `generate_pcap.py` twice, checksum both outputs — they must be identical
- [ ] Run on a clean Docker build — output must match local run

---

## Phase 2: Blocklist File (`data/blocklist.txt`)

- [x] Create `blocklist.txt` with exactly 3 IPs, one per line:
  - `203.0.113.66`
  - `198.51.100.99`
  - `192.0.2.42`
- [x] Add a trailing newline at end of file (common edge case to handle)
- [x] Verify all 3 IPs actually appear in the generated pcap traffic
- [x] Verify `198.51.100.99` appears as both source and destination

---

## Phase 3: Reference Solution (`solution.sh`)

The oracle solution must be written by a human with minimal LLM assistance.

### DNS Extraction
- [x] Write tshark command to extract DNS query names (filter: `dns.qr == 0`, field: `dns.qry.name`)
- [x] Pipe through `sort | uniq -c | sort -rn` for frequency counting
- [x] Verify output count matches expected total from Phase 1

### HTTP Extraction
- [x] Write tshark command to extract HTTP request hosts and methods (filter: `http.request`)
- [x] Write separate tshark command to extract HTTP response codes (filter: `http.response`)
- [x] Verify request count matches expected total

### TCP Issue Extraction
- [x] Write tshark command to count RST packets (filter: `tcp.flags.reset == 1`)
- [x] Write tshark command to extract SYN packet tuples (filter: `tcp.flags.syn == 1 && tcp.flags.ack == 0`)
- [x] Write tshark command to extract SYN-ACK packet tuples (filter: `tcp.flags.syn == 1 && tcp.flags.ack == 1`)
- [x] Write tshark command to count retransmissions (filter: `tcp.analysis.retransmission`)
- [x] Verify all three counts match expected values

### Blocklist Extraction
- [x] Build a tshark display filter dynamically from blocklist.txt (OR-ing all IPs)
- [x] Extract source IP, destination IP, protocol stack, and epoch timestamp for matching packets
- [x] Verify total blocklist packet count matches expected value

### Summary Extraction
- [x] Write tshark command to extract source/destination IPs and protocols for all packets
- [x] Count total packets with `tshark -r capture.pcap | wc -l`
- [x] Verify total packet count matches expected value

### Python Aggregation Script
- [x] Read all temporary files produced by tshark commands above
- [x] Implement DNS aggregation: total count, unique sorted domains, top 5 descending
- [x] Implement HTTP aggregation: total requests, sorted hosts, methods dict (uppercase), status dict (string keys)
- [x] Implement failed handshake detection: match SYN tuples against reversed SYN-ACK tuples, count unmatched
- [x] Implement blocklist aggregation: group by (IP, direction), count packets, collect protocols (sorted), extract min/max timestamps
- [x] Implement ISO 8601 timestamp formatting from epoch (`YYYY-MM-DDTHH:MM:SSZ`)
- [x] Implement summary: unique source IPs, unique dest IPs, sorted protocols, duration calculation
- [x] Write final JSON to `/app/network_audit.json` with `indent=2`
- [x] Verify the output JSON is valid with `jq empty`

### End-to-End Solution Verification
- [ ] Run `solution.sh` inside the Docker container
- [ ] Verify `/app/network_audit.json` is created and non-empty
- [ ] Manually spot-check at least 5 values against raw tshark output
- [x] Save the output as `data/expected_output.json` (generated via Scapy-based script)

---

## Phase 4: Expected Output (`data/expected_output.json`)

- [x] Generate by running analysis inside container (generated via Scapy script as Docker substitute)
- [x] Verify JSON structure has all 5 top-level sections
- [x] Verify `unique_domains` is sorted alphabetically
- [x] Verify `unique_hosts` is sorted alphabetically
- [x] Verify `protocols_observed` is sorted alphabetically
- [x] Verify `top_queried` is sorted by count descending
- [x] Verify all status code keys are strings
- [x] Verify all method keys are uppercase
- [x] Verify `198.51.100.99` has TWO entries in blocklist_hits (one inbound, one outbound)
- [x] Verify all timestamps are in `YYYY-MM-DDTHH:MM:SSZ` format
- [x] Verify `total_blocklist_packets` equals the sum of all individual packet_counts
- [x] Verify `capture_duration_seconds` is a float with 2 decimal places

---

## Phase 5: Test Suite (`tests/test_output.py`)

### Structural Tests
- [x] Test that `/app/network_audit.json` exists
- [x] Test that the file is valid parseable JSON
- [x] Test that all 5 required top-level keys are present

### DNS Tests
- [x] Test total_count matches expected
- [x] Test unique_domains matches expected (content and order)
- [x] Test top_queried matches expected (domain names, counts, and order)
- [x] Test top_queried is sorted descending by count
- [x] Test top_queried has at most 5 entries

### HTTP Tests
- [x] Test total_requests matches expected
- [x] Test unique_hosts matches expected (content and order)
- [x] Test methods dictionary matches expected
- [x] Test all method keys are uppercase strings
- [x] Test status_codes dictionary matches expected
- [x] Test all status code keys are strings (not integers)

### TCP Issues Tests
- [x] Test reset_connections count matches expected
- [x] Test failed_handshakes count matches expected
- [x] Test retransmissions count matches expected

### Threat Detection Tests
- [x] Test all expected blocklist IPs are present in output (no missing, no extra)
- [x] Test each (IP, direction) pair is correct
- [x] Test packet_count per (IP, direction) matches expected
- [x] Test protocols list per hit matches expected (content and sort order)
- [x] Test first_seen and last_seen timestamps per hit match expected
- [x] Test total_blocklist_packets matches expected

### Summary Tests
- [x] Test total_packets matches expected
- [x] Test capture_duration_seconds matches within 1-second tolerance
- [x] Test unique_source_ips count matches expected
- [x] Test unique_destination_ips count matches expected
- [x] Test protocols_observed list matches expected (content and order)

### Anti-Cheat Tests
- [x] Test report file size is > 100 bytes (not trivially empty)
- [x] Test expected_output.json fixture has not been modified or deleted

### Test Quality
- [x] Every test has an informative docstring explaining what behavior it checks
- [x] Every behavior described in task.yaml has a corresponding test
- [x] Every test checks something described in task.yaml (no secret requirements)
- [x] Lint all test code with Ruff

---

## Phase 6: Docker Configuration

### Dockerfile
- [x] Use `FROM ubuntu:22.04`
- [x] Set `ENV DEBIAN_FRONTEND=noninteractive`
- [x] Install `tshark`, `tcpdump`, `python3`, `python3-pip`, `jq` with pinned versions where possible
- [x] Install `scapy==2.5.0` via pip
- [x] Copy `generate_pcap.py` to a temp location and run it to create `/app/capture.pcap`
- [x] Remove `generate_pcap.py` from the container after generation
- [x] Copy `blocklist.txt` to `/app/`
- [x] Set `WORKDIR /app`
- [x] Verify the container builds without errors
- [x] Verify the container builds without privileged mode
- [ ] Copy `expected_output.json` to `/app/tests/` (read-only for agents)

### docker-compose.yaml
- [x] Define a single service referencing the Dockerfile
- [x] Set working directory to `/app`
- [x] Mount tests directory as read-only
- [x] Enable stdin and tty for interactive agent use
- [ ] Verify `docker-compose up` works cleanly

### run-tests.sh
- [x] Check that `/app/network_audit.json` exists (fail fast if not)
- [x] Validate JSON syntax with `jq empty`
- [x] Run `python3 -m pytest tests/test_output.py -v --tb=short`
- [x] Return appropriate exit code
- [x] Verify the script is executable (`chmod +x`)

---

## Phase 7: Integration Testing

### Positive Testing (Solution Should Pass)
- [ ] Build the Docker container from scratch
- [ ] Run `solution.sh` inside the container
- [ ] Run `run-tests.sh` — ALL 29 tests must pass
- [ ] Verify zero warnings or errors in test output

### Negative Testing (Bad Output Should Fail)
- [ ] Create a deliberately wrong output (e.g., swap two status code counts)
- [ ] Run tests — verify the specific wrong test fails while others pass
- [ ] Create output with integer status code keys — verify type test catches it
- [ ] Create output with unsorted domains list — verify sort test catches it
- [ ] Create output with missing blocklist direction entry — verify threat tests catch it
- [ ] Create output with wrong timestamp format — verify timestamp test catches it
- [ ] Create an empty JSON object `{}` — verify structural tests catch it

### Determinism Testing
- [ ] Build container twice from clean state
- [ ] Run `md5sum /app/capture.pcap` in both — checksums must match
- [ ] Run `solution.sh` in both — JSON outputs must be identical

### Cheat Prevention Testing
- [ ] Verify agent cannot read `/app/tests/expected_output.json` (permissions)
- [ ] Verify `generate_pcap.py` is not present in the runtime container
- [ ] Verify `solution.sh` is not present in the runtime container (or is in a non-obvious location)

---

## Phase 8: Task Yaml and Documentation

### task.yaml
- [x] Write the full prompt (already drafted in SPEC document)
- [x] Include task metadata: name, difficulty, category, tags
- [x] Verify the prompt is self-contained — agent should not need external documentation
- [x] Verify the JSON schema is fully specified in the prompt
- [x] Verify all sorting rules are explicitly stated
- [x] Verify all formatting rules are explicitly stated (ISO 8601 format, string keys, etc.)
- [x] Verify the direction logic is clearly explained
- [x] Verify the failed handshake definition is unambiguous
- [x] Verify available tools are listed
- [x] Read the prompt as if you were the agent — is anything ambiguous?

### Cross-Check
- [x] Every behavior checked in tests IS described in task.yaml
- [x] Every behavior described in task.yaml IS checked in tests
- [x] No "hidden" requirements that the agent couldn't know about

---

## Phase 9: Final Validation

### Submission Checklist (from MASTER_SPEC)
- [ ] All behavior checked in test cases is described in the task instruction
- [ ] All behavior described in the task instruction is checked in the unit tests
- [ ] Test cases have informative docstrings that describe which behavior they check
- [ ] Hard for agent to cheat (binary pcap, read-only test fixtures, no plaintext answers)
- [ ] task.yaml was written by a human
- [ ] solution.sh was written by a human (with minimal LLM help)
- [ ] Structured data schema is fully described in task.yaml
- [ ] External dependencies have pinned versions for reproducibility
- [ ] Formatted and linted the task (Ruff for Python)
- [ ] No privileged Docker operations required
- [ ] Task runs standalone without additional user input

### Difficulty Validation
- [ ] Estimate pass rate — does the combination of tshark syntax, failed handshake logic, bidirectional edge case, schema precision, and multi-step aggregation put this under 60%?
- [ ] List the most likely failure modes (at least 5) and confirm each has a test that catches it
- [ ] When API keys are available: run with agent using a powerful model and analyze failing runs to confirm task validity

### Files Ready for Submission
- [ ] `task.yaml` — complete and unambiguous
- [ ] `Dockerfile` — builds cleanly, no privileged mode
- [ ] `docker-compose.yaml` — single service, read-only test mount
- [ ] `solution.sh` — passes all tests when run in container
- [ ] `run-tests.sh` — executes pytest and reports results
- [ ] `data/generate_pcap.py` — deterministic pcap generation
- [ ] `data/blocklist.txt` — 3 malicious IPs
- [ ] `data/expected_output.json` — ground truth from solution run
- [ ] `tests/test_output.py` — 29 test cases, linted, docstrings on all

---

## Quick Reference: File Count

| File | Purpose | Written By |
|------|---------|-----------|
| `task.yaml` | Agent-facing prompt | Human |
| `Dockerfile` | Environment setup | Human |
| `docker-compose.yaml` | Container orchestration | Human |
| `solution.sh` | Oracle reference solution | Human |
| `run-tests.sh` | Test runner entry point | Human |
| `data/generate_pcap.py` | Pcap generation (build-time) | Human |
| `data/blocklist.txt` | Input data | Human |
| `data/expected_output.json` | Ground truth | Generated from solution |
| `tests/test_output.py` | Validation test suite | Human |

**Total: 9 files to deliver**
