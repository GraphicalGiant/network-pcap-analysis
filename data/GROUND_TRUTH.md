# Ground Truth Data for Network Packet Capture Analysis

This file documents the exact, expected values for all metrics in the generated pcap file.
These values are deterministic due to random seed = 42.

**File:** `capture.pcap`
**MD5 Hash:** `9b7cfa9a3e97743a627c199bdfb9a4d2`
**Total Packets:** 927
**Capture Duration:** ~396.94 seconds

---

## DNS Queries

**Total DNS Query Packets (QR=0):** 115

**All Unique Domains (alphabetically sorted):**
1. amazon.com
2. apple.com
3. cloudflare.com
4. example.com
5. facebook.com
6. github.com
7. google.com
8. linkedin.com
9. microsoft.com
10. netflix.com
11. reddit.com
12. stackoverflow.com
13. twitter.com
14. wikipedia.org
15. youtube.com

**Top 5 Most Queried Domains (descending by count):**
1. example.com - 25 queries
2. google.com - 22 queries
3. github.com - 18 queries
4. stackoverflow.com - 14 queries
5. reddit.com - 10 queries

**DNS Response Packets:** ~103-107 (approximately 90% of queries get responses)

---

## HTTP Traffic

**Total HTTP Requests:** 75
- GET requests: 60
- POST requests: 15

**Unique HTTP Hosts (alphabetically sorted):**
- amazon.com
- example.com
- facebook.com
- github.com
- google.com
- reddit.com
- stackoverflow.com
- twitter.com

**HTTP Methods:**
- GET: 60
- POST: 15

**HTTP Response Status Codes (60 total responses - NOT equal to 75 requests):**
- 200: 35 responses
- 301: 8 responses
- 404: 12 responses
- 500: 5 responses

---

## TCP Issues

**TCP RST Packets:** 8
- At least 1 RST from blocklist IP (203.0.113.66)

**Failed Handshakes (SYN without SYN-ACK):** 5
- At least 1 failed handshake to blocklist IP (192.0.2.42)

**TCP Retransmissions:** 10
- 5 original packets, each retransmitted twice

---

## Blocklist Traffic

**Blocklist IPs:**
1. 203.0.113.66
2. 198.51.100.99
3. 192.0.2.42

**Total Blocklist Packets:** 24 (includes cross-category overlaps)

**Breakdown by IP and Direction:**

### 203.0.113.66
- **Outbound** (local → blocklist): 7 packets
  - Mixed protocols: UDP, TCP, HTTP
- **Inbound** (blocklist → local): 4 packets
  - Includes 1 TCP RST packet (cross-category overlap)

### 198.51.100.99 (CRITICAL BIDIRECTIONAL EDGE CASE)
- **Outbound** (local → blocklist): 8 packets
  - Mixed protocols: TCP, UDP
- **Inbound** (blocklist → local): 4 packets
  - Mixed protocols: TCP, UDP

### 192.0.2.42
- **Outbound** (local → blocklist): 1 packet
  - This is the failed handshake (SYN to blocklist IP, cross-category overlap)
- **Inbound** (blocklist → local): 0 packets

**Note:** 198.51.100.99 is the ONLY IP that appears as BOTH source AND destination, requiring TWO separate entries in the threat detection output.

---

## Background Traffic

**Normal TCP Sessions:** 40 complete sessions
- Each session: SYN, SYN-ACK, ACK, DATA, FIN = 5 packets
- Total: ~200 packets

**ICMP Echo Pairs:** 10 pairs (20 packets total)
- 10 echo requests (type 8)
- 10 echo replies (type 0)

**TLS Traffic:** 15 sessions
- 15 Client Hello packets
- 15 Server Hello packets
- Total TLS handshake packets: 30
- Each TLS session includes TCP handshake first (3 packets)

---

## Summary Statistics

**Total Packets:** 927

**Capture Duration:** ~396.94 seconds (~6.6 minutes)

**Expected Protocol Layers (alphabetically sorted):**
- eth (Ethernet)
- icmp
- ip
- tcp
- udp

**Note:** The exact list of protocols observed depends on how tshark parses the frame.protocols field.

**Unique Source IPs:** ~41+ (all LOCAL_HOSTS + blocklist IPs as sources)

**Unique Destination IPs:** ~8+ (EXTERNAL_SERVERS + LOCAL_DNS_SERVER + blocklist IPs as destinations)

---

## Packet Category Breakdown

| Category | Packet Count |
|----------|--------------|
| DNS (queries + responses) | 222 |
| HTTP (including TCP handshakes) | 360 |
| TCP Issues (RST + failed handshakes + retransmissions) | 28 |
| Blocklist Traffic | 22 |
| Background Traffic | 295 |
| **TOTAL** | **927** |

---

## Determinism Verification

**Command to verify:**
```bash
python generate_pcap.py
md5sum capture.pcap  # Should always be: 9b7cfa9a3e97743a627c199bdfb9a4d2
```

**Determinism guaranteed by:**
- Fixed random seed: `random.seed(42)`
- Deterministic timestamp increments
- Fixed sequence numbers
- Controlled packet ordering

---

## Testing Notes

These exact values will be used in Phase 5 to create the expected_output.json fixture and test cases.

Key edge cases to test:
1. Response count ≠ request count (60 responses vs 75 requests)
2. Bidirectional blocklist IP (198.51.100.99)
3. Cross-category overlaps (RST from blocklist IP, failed handshake to blocklist IP)
4. Top 5 domains have no tie at 5th position
5. All lists that should be sorted alphabetically
6. Status codes as strings, not integers
7. HTTP methods as uppercase strings
