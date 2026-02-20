# network-pcap-analysis

A [Terminal-Bench](https://github.com/terminal-bench/terminal-bench) task that evaluates an AI agent's ability to analyze a binary network packet capture and produce a structured JSON audit report — using only command-line tools inside a Docker container.

| Field | Value |
|-------|-------|
| Difficulty | Medium (target pass rate < 60%) |
| Category | system-administration |
| Tags | networking, security, forensics, data-processing, pcap, tshark |

---

## Table of Contents

1. [What This Task Tests](#what-this-task-tests)
2. [How It Works](#how-it-works)
3. [File Structure](#file-structure)
4. [Prerequisites](#prerequisites)
5. [Running the Task](#running-the-task)
6. [Running the Reference Solution](#running-the-reference-solution)
7. [Running the Tests](#running-the-tests)
8. [Local Development](#local-development)
9. [Expected Output Schema](#expected-output-schema)
10. [Ground Truth Values](#ground-truth-values)
11. [Implementation Status](#implementation-status)

---

## What This Task Tests

The agent receives a pre-captured network packet file (`.pcap`) and a blocklist of known-malicious IPs. It must extract five categories of network intelligence and write them to a single JSON file — getting every count, sort order, data type, and timestamp format exactly right.

This is a **medium-difficulty** task because:

- The pcap is binary — you can't `cat` or `grep` it; you must use `tshark` or Scapy
- Each section requires a different extraction pipeline with tshark-specific filter syntax
- Failed handshake detection requires correlating SYN packets against reversed SYN-ACK tuples
- One blocklist IP appears as both source and destination, requiring two separate entries
- Schema precision matters: status code keys must be strings, method keys uppercase, lists sorted

---

## How It Works

```
┌─────────────────────────────────────────────────────┐
│                  DOCKER BUILD TIME                   │
│                                                      │
│  1. Install tshark, python3, scapy==2.5.0, jq       │
│  2. Run generate_pcap.py → /app/capture.pcap         │
│  3. Copy blocklist.txt  → /app/blocklist.txt         │
│  4. Delete generate_pcap.py from container           │
│  5. Copy expected_output.json → /app/tests/ (ro)    │
└─────────────────────────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────┐
│                   AGENT RUNTIME                      │
│                                                      │
│  Agent sees:  /app/capture.pcap                      │
│               /app/blocklist.txt                     │
│  Tools:       tshark, tcpdump, python3, scapy, jq   │
│                                                      │
│  Agent must produce: /app/network_audit.json         │
└─────────────────────────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────┐
│                  TEST EXECUTION                      │
│                                                      │
│  run-tests.sh:                                       │
│    1. Check network_audit.json exists                │
│    2. Validate JSON syntax with jq                   │
│    3. Run pytest tests/test_output.py (30 tests)     │
└─────────────────────────────────────────────────────┘
```

---

## File Structure

```
network-pcap-analysis/
│
│  ── Submission files (what Terminal-Bench requires) ──
│
├── task.yaml                    # Agent-facing prompt: describes the task,
│                                #   required output schema, rules, and constraints
│
├── Dockerfile                   # Container environment:
│                                #   Ubuntu 22.04 + tshark + tcpdump + python3 +
│                                #   scapy==2.5.0 + jq; generates capture.pcap at build time
│
├── docker-compose.yaml          # Orchestration: single service, /app working dir,
│                                #   stdin/tty enabled, tests/ mounted read-only
│
├── solution.sh                  # Oracle reference solution:
│                                #   runs tshark extractions then calls aggregate.py
│
├── run-tests.sh                 # Test runner entry point:
│                                #   validates JSON exists, checks syntax, runs pytest
│
├── aggregate.py                 # Python aggregation script (called by solution.sh):
│                                #   reads tshark temp files, computes all metrics,
│                                #   writes /app/network_audit.json
│
│  ── Data directory ──
│
├── data/
│   ├── generate_pcap.py         # Deterministic pcap generator (Scapy, seed=42).
│   │                            #   Run at Docker build time; NOT present in container.
│   │                            #   Produces 927 packets across 5 traffic categories.
│   │
│   ├── blocklist.txt            # Input data: 3 known-malicious IP addresses, one per line.
│   │                            #   Copied to /app/blocklist.txt inside the container.
│   │
│   ├── capture.pcap             # Generated binary packet capture (~75 KB).
│   │                            #   Not committed to git (reproducible via generate_pcap.py).
│   │                            #   MD5: 9b7cfa9a3e97743a627c199bdfb9a4d2
│   │
│   ├── expected_output.json     # Ground truth: the correct network_audit.json output.
│   │                            #   Copied to /app/tests/ inside the container (read-only).
│   │                            #   Used as the pytest fixture for all 30 tests.
│   │
│   └── GROUND_TRUTH.md          # Human-readable documentation of all expected values
│                                #   and traffic categories in the generated pcap.
│
│  ── Test directory ──
│
├── tests/
│   ├── test_output.py           # Main test suite (30 tests, 7 classes).
│   │                            #   Validates the agent's network_audit.json against
│   │                            #   expected_output.json across all five sections.
│   │
│   └── test_pcap_generation.py  # Development-only: verifies generate_pcap.py is
│                                #   deterministic and produces a valid pcap file.
│
│  ── Documentation ──
│
└── docs/
    ├── MASTER_SPEC.md           # Full task specification (problem statement, edge cases,
    │                            #   difficulty analysis, comparison with existing tasks)
    ├── MASTER_ARCHITECTURE.md   # Technical design (Docker strategy, data generation,
    │                            #   solution approach, test suite design)
    └── MASTER_CHECKLIST.md      # Implementation progress tracker (phase-by-phase checklist)
```

---

## Prerequisites

- [Docker Desktop](https://www.docker.com/products/docker-desktop/) (to build and run the container)
- [uv](https://github.com/astral-sh/uv) or Python 3.10+ with pip (for local development only)

---

## Running the Task

This is the standard Terminal-Bench evaluation flow.

### 1. Build the container

```bash
docker compose build
```

This installs all tools and runs `generate_pcap.py` to create `/app/capture.pcap` inside the image. The generator script is then deleted so the agent cannot use it.

### 2. Start the container and enter a shell

```bash
docker compose run --rm network-pcap-analysis bash
```

You are now inside `/app` as the agent would be. You can see:

```
/app/
├── capture.pcap      ← the binary pcap to analyze
├── blocklist.txt     ← 3 malicious IPs
└── tests/
    └── expected_output.json  ← read-only fixture (agent should not access this)
```

### 3. Attempt the task

Analyze the pcap using any combination of available tools and write your result to `/app/network_audit.json`. See `task.yaml` for the full prompt and required schema.

---

## Running the Reference Solution

The reference solution uses tshark for extraction and Python for aggregation.

```bash
# Inside the container:
bash /app/solution.sh
```

This produces `/app/network_audit.json`. The solution runs in two phases:

1. **Extraction** (`solution.sh`) — runs 6 targeted `tshark` commands writing results to `/tmp/`
2. **Aggregation** (`aggregate.py`) — reads the temp files, computes all metrics, writes JSON

---

## Running the Tests

### Inside the container (standard evaluation)

```bash
# Inside the container, after the agent (or solution.sh) has written network_audit.json:
bash /app/run-tests.sh
```

`run-tests.sh` does three things in order:
1. Checks `/app/network_audit.json` exists — exits 1 immediately if not
2. Validates JSON syntax with `jq empty`
3. Runs `pytest tests/test_output.py -v --tb=short`

### Outside the container (development)

Point the test suite at local files using environment variables:

```bash
REPORT_PATH=./data/expected_output.json \
FIXTURE_PATH=./data/expected_output.json \
pytest tests/test_output.py -v
```

---

## Local Development

### Setup

```bash
# Create and activate a virtual environment with uv
uv venv
source .venv/bin/activate   # Linux/macOS
.venv\Scripts\activate      # Windows

# Install dependencies
uv pip install scapy==2.5.0 pytest
uv tool install ruff
```

### Regenerate the pcap

The pcap is not committed to git. Regenerate it locally with:

```bash
python data/generate_pcap.py
# Output: data/capture.pcap
# MD5 should always be: 9b7cfa9a3e97743a627c199bdfb9a4d2
```

The generator uses `random.seed(42)` — running it twice produces byte-identical output.

### Run the pcap generation tests

```bash
pytest tests/test_pcap_generation.py -v
```

### Lint and format

```bash
ruff check .
ruff format .
```

---

## Expected Output Schema

The agent must write `/app/network_audit.json` with this exact structure:

```json
{
  "dns_queries": {
    "total_count": 115,
    "unique_domains": ["amazon.com", "apple.com", "..."],
    "top_queried": [
      {"domain": "example.com", "count": 25},
      {"domain": "google.com",  "count": 22}
    ]
  },
  "http_analysis": {
    "total_requests": 77,
    "unique_hosts": ["amazon.com", "example.com", "..."],
    "methods": {"GET": 62, "POST": 15},
    "status_codes": {"200": 35, "301": 8, "404": 12, "500": 5}
  },
  "tcp_issues": {
    "reset_connections": 9,
    "failed_handshakes": 7,
    "retransmissions": 10
  },
  "threat_detection": {
    "blocklist_hits": [
      {
        "ip": "198.51.100.99",
        "direction": "inbound",
        "packet_count": 4,
        "protocols": ["eth", "ip", "tcp", "udp"],
        "first_seen": "2023-11-14T22:18:16Z",
        "last_seen":  "2023-11-14T22:18:30Z"
      }
    ],
    "total_blocklist_packets": 24
  },
  "summary": {
    "total_packets": 927,
    "capture_duration_seconds": 396.94,
    "unique_source_ips": 52,
    "unique_destination_ips": 53,
    "protocols_observed": ["dns", "eth", "icmp", "ip", "tcp", "udp"]
  }
}
```

**Key formatting rules (each has a dedicated test):**

| Rule | Correct | Wrong |
|------|---------|-------|
| Status code keys | `"200"` (string) | `200` (integer) |
| Method keys | `"GET"` (uppercase) | `"get"` (lowercase) |
| Sorted lists | alphabetical | any other order |
| Timestamps | `"2023-11-14T22:13:30Z"` | `"2023-11-14T22:13:30.123Z"` |
| Bidirectional IPs | two separate entries | one merged entry |

---

## Ground Truth Values

| Metric | Value |
|--------|-------|
| Total packets | 927 |
| Capture duration | 396.94 s |
| DNS query packets | 115 |
| Unique domains queried | 15 |
| Top queried domain | example.com (25 times) |
| HTTP request packets | 77 (62 GET + 15 POST) |
| HTTP response packets | 60 (intentionally ≠ requests) |
| HTTP response hosts | 9 unique hosts |
| TCP RST packets | 9 |
| Failed TCP handshakes | 7 |
| TCP retransmissions | 10 |
| Blocklist IPs | 3 (203.0.113.66, 198.51.100.99, 192.0.2.42) |
| Blocklist (IP, direction) pairs | 5 |
| Total blocklist packets | 24 |
| Unique source IPs | 52 |
| Unique destination IPs | 53 |
| Protocols observed | dns, eth, icmp, ip, tcp, udp |

**Critical edge cases embedded in the pcap:**

- **Bidirectional blocklist IP** — `198.51.100.99` is both a source (4 inbound packets) and a destination (8 outbound packets). The correct output has two separate entries for it.
- **Response ≠ request count** — 60 HTTP responses vs 77 requests. Tests whether the agent conflates them.
- **Cross-category overlaps** — one RST packet comes FROM a blocklist IP; one failed handshake goes TO a blocklist IP. Both categories must count it.
- **Top-5 domains have no tie** — reddit.com is 5th with 10 queries; twitter.com is 6th with 7. No ambiguity at the cutoff.

---

## Implementation Status

| Phase | Description | Status |
|-------|-------------|--------|
| 1 | Pcap data generation (`data/generate_pcap.py`) | Complete |
| 2 | Blocklist file (`data/blocklist.txt`) | Complete |
| 3 | Reference solution (`solution.sh` + `aggregate.py`) | Complete |
| 4 | Expected output (`data/expected_output.json`) | Complete |
| 5 | Test suite (`tests/test_output.py`, 30 tests) | Complete |
| 6 | Docker config (`Dockerfile`, `docker-compose.yaml`, `run-tests.sh`) | Complete |
| 7 | Integration testing (Docker end-to-end) | Pending |
| 8 | Task prompt (`task.yaml`) | Complete |
| 9 | Final validation and submission | Pending |

See `docs/MASTER_CHECKLIST.md` for the full item-by-item progress tracker.
