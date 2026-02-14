# Network Packet Capture Analysis — SPECIFICATION

## Terminal-Bench Task: `network-pcap-analysis`

| Field       | Value                |
|-------------|----------------------|
| Difficulty  | Medium               |
| Category    | system-administration |
| Tags        | networking, security, forensics, data-processing, pcap, tshark |
| Target Pass Rate | < 60% (Medium threshold) |

---

## 1. Problem Statement

The agent is given a pre-captured network packet capture file (`.pcap`) and a text file containing known-malicious IP addresses (a blocklist). The agent must analyze the packet capture using command-line network analysis tools, extract specific network intelligence across five categories, and produce a single structured JSON audit report.

This simulates a real-world task that network engineers and security analysts perform regularly: triaging a packet capture to understand what happened on a network, identify anomalies, and flag potentially malicious activity.

---

## 2. What the Agent Receives

The Docker environment will have the following pre-loaded:

- **`/app/capture.pcap`** — A binary network packet capture file containing several hundred packets of mixed traffic types (DNS, HTTP, TCP, ICMP, TLS). This file is generated deterministically at Docker build time so that every test run produces identical results.

- **`/app/blocklist.txt`** — A plain text file with one IP address per line (3 IPs total). These represent known-malicious addresses that the agent must cross-reference against all traffic in the capture.

- **Pre-installed tools** — `tshark` (Wireshark CLI), `tcpdump`, `python3` with `scapy` library, and `jq` for JSON validation. The agent may use any combination of these tools.

---

## 3. What the Agent Must Produce

A single file: **`/app/network_audit.json`**

This file must be valid JSON and conform to an exact schema with five top-level sections described below.

### 3.1 DNS Queries Section

The agent must extract all DNS query packets (not responses) from the capture and report:

- **total_count** — The total number of DNS query packets observed.
- **unique_domains** — A list of every unique domain name queried, sorted alphabetically.
- **top_queried** — The top 5 most frequently queried domains, each with domain name and count, sorted by count in descending order.

### 3.2 HTTP Analysis Section

The agent must extract all HTTP request and response packets and report:

- **total_requests** — The total number of HTTP requests observed.
- **unique_hosts** — A list of every unique HTTP host header value, sorted alphabetically.
- **methods** — A dictionary mapping each HTTP method (GET, POST, etc.) to its count. Keys must be uppercase strings.
- **status_codes** — A dictionary mapping each HTTP response status code to its count. Keys must be strings (e.g., "200" not 200).

### 3.3 TCP Issues Section

The agent must detect three categories of TCP problems:

- **reset_connections** — The count of packets with the TCP RST flag set.
- **failed_handshakes** — The count of TCP SYN packets that never received a corresponding SYN-ACK within the capture. This requires correlating SYN packets with SYN-ACK packets by matching source/destination IP and port tuples.
- **retransmissions** — The count of TCP retransmission packets (packets with duplicate sequence numbers).

### 3.4 Threat Detection Section

The agent must read the blocklist file and cross-reference every IP against all traffic in the capture:

- **blocklist_hits** — An array of objects, one per unique (IP, direction) pair. Each object contains:
  - **ip** — The blocklisted IP address.
  - **direction** — "outbound" if the blocklisted IP is the packet destination (local machine sending data TO the bad IP), "inbound" if the blocklisted IP is the packet source (bad IP sending data TO the local machine). If the same IP appears as both source and destination in different packets, there must be two separate entries.
  - **packet_count** — How many packets involved this IP in this direction.
  - **protocols** — A sorted list of all protocol layers observed in these packets.
  - **first_seen** — ISO 8601 UTC timestamp of the earliest packet involving this IP/direction.
  - **last_seen** — ISO 8601 UTC timestamp of the latest packet involving this IP/direction.

- **total_blocklist_packets** — The sum of all packet counts across all blocklist hits.

### 3.5 Summary Section

The agent must compute overall capture statistics:

- **total_packets** — The total number of packets in the capture file.
- **capture_duration_seconds** — The time difference between the first and last packet, as a float rounded to 2 decimal places.
- **unique_source_ips** — The count of distinct source IP addresses.
- **unique_destination_ips** — The count of distinct destination IP addresses.
- **protocols_observed** — A sorted alphabetical list of all unique protocol names observed across the entire capture.

---

## 4. Rules and Constraints

- All list fields that are specified as "sorted" must be sorted alphabetically (case-sensitive).
- The "local network" is defined as `10.0.0.0/8`. All other IPs are considered external.
- ISO 8601 timestamps must use the format `YYYY-MM-DDTHH:MM:SSZ` (UTC, no milliseconds).
- If any section has zero results (e.g., no DNS queries found), the section must still be present in the output with empty lists and zero counts — never omit a section.
- The agent must not modify the input files (`capture.pcap`, `blocklist.txt`).
- The agent must not access the test fixtures or expected output files.
- The report must be parseable by Python's `json.load()` without errors.

---

## 5. Why This Task Is Medium Difficulty

This task targets the < 60% pass rate required for Medium difficulty. The following aspects make it challenging for AI agents:

### 5.1 Binary Input Format
The pcap file cannot be read with `cat`, `grep`, or any text tool. The agent must know to use `tshark` or `tcpdump` with correct syntax, or write a Scapy-based Python script. Agents that attempt text-based approaches will fail completely.

### 5.2 Tool-Specific Filter Syntax
`tshark` display filters have their own syntax (e.g., `dns.qr == 0` for queries, `tcp.flags.syn == 1 && tcp.flags.ack == 0` for SYN-only packets). Getting these filters wrong produces wrong counts silently — there are no error messages for logically incorrect filters.

### 5.3 Multi-Step Aggregation
Each section requires a different extraction → aggregation → formatting pipeline. The agent must chain at least 5-6 different tshark commands (or equivalent), parse their outputs, and combine them into one coherent JSON structure.

### 5.4 Cross-Referencing Logic
Threat detection requires reading the blocklist file, building a filter or lookup structure, scanning all packets, and determining direction by comparing each packet's source/destination against the blocklist. This is not a single command — it requires programmatic logic.

### 5.5 Failed Handshake Detection
This is the trickiest sub-task. The agent must find all SYN packets, find all SYN-ACK packets, match them by connection tuple (accounting for the IP/port swap between SYN and SYN-ACK), and count the unmatched SYNs. Most agents will either skip this or implement it incorrectly.

### 5.6 Bidirectional Blocklist Edge Case
One blocklist IP intentionally appears as both a source and a destination in different packets. The task spec requires separate entries for each direction. Agents that group by IP alone (without considering direction) will fail this test.

### 5.7 Schema Precision
Small mistakes — integer status codes instead of strings, unsorted arrays, missing sections, wrong timestamp format — each cause specific test failures. The agent must get every formatting detail right simultaneously.

### 5.8 Protocol Layer Extraction
The `frame.protocols` field in tshark returns colon-separated protocol stacks like `eth:ethertype:ip:tcp:http`. The agent must decide which layer(s) to report and must handle this consistently across all sections.

---

## 6. Edge Cases Embedded in the Data

| Edge Case | Description | What Goes Wrong If Missed |
|-----------|-------------|---------------------------|
| Bidirectional blocklist IP | One malicious IP is both a source (inbound) and destination (outbound) in different packets | Missing one direction entry, wrong packet counts |
| DNS query for same domain from multiple source IPs | e.g., three different local machines all query `example.com` | Under-counting if agent deduplicates by source |
| HTTP response without a matching request in the capture | The capture may start mid-connection | Inflated request count if agent counts responses as requests |
| TCP SYN to a blocklist IP that gets RST back | Same packet set contributes to failed handshakes, blocklist hits, AND reset count | Missing cross-category correlation |
| Same timestamp on multiple packets | Two packets at the exact same second | Timestamp formatting must still be correct, first_seen could equal last_seen |
| Zero-count sections | e.g., if a particular HTTP method has zero occurrences, it shouldn't appear in methods dict, but the methods dict itself must exist | Missing keys vs missing sections confusion |
| Protocol stack depth varies | Some packets have 3 layers, others have 6 | Inconsistent protocol extraction if agent only looks at one layer |
| Blocklist file has trailing newline | Common text file edge case | Extra empty string in blocklist set, causing false matches |

---

## 7. Comparison with Existing Terminal-Bench Tasks

This task fills a clear gap in the existing Terminal-Bench registry:

- **No existing pcap/network forensics task** — The closest existing tasks are `cron-broken-network` (fix a networking issue) and `intrusion-detection` (parse text log files). This task works with actual binary packet captures.
- **Unique tool requirement** — `tshark`/`tcpdump` are not used in any existing task.
- **Unique data format** — Binary pcap is fundamentally different from CSV, JSON, SQLite, or text logs used in other tasks.
- **Security + data processing crossover** — Combines threat intelligence (blocklist matching) with data engineering (aggregation, schema compliance), which no existing task does.

---

## 8. Success Criteria Summary

The task is considered passed if and only if:

1. `/app/network_audit.json` exists and is valid JSON.
2. All five top-level sections are present.
3. Every numeric count matches the expected value exactly.
4. Every sorted list matches the expected list exactly (same elements, same order).
5. Every timestamp matches the expected ISO 8601 string exactly.
6. Every blocklist hit has the correct IP, direction, packet count, protocols, and timestamps.
7. Capture duration matches within a 1-second tolerance.
8. The agent did not read or copy the expected output test fixture.
