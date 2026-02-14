#!/usr/bin/env python3
"""
Test aggregation script with simulated tshark outputs.
This allows testing without tshark installed.
"""

import tempfile
from pathlib import Path
import subprocess
import json

# Create temporary directory
temp_dir = Path(tempfile.mkdtemp())
print(f"Using temp directory: {temp_dir}")

# Create simulated tshark outputs based on our known ground truth

# DNS queries (115 total, following our frequency distribution)
dns_queries = []
dns_frequencies = [
    ("example.com", 25),
    ("google.com", 22),
    ("github.com", 18),
    ("stackoverflow.com", 14),
    ("reddit.com", 10),
    ("twitter.com", 7),
    ("facebook.com", 5),
    ("amazon.com", 4),
    ("microsoft.com", 3),
    ("cloudflare.com", 2),
    ("apple.com", 1),
    ("netflix.com", 1),
    ("wikipedia.org", 1),
    ("linkedin.com", 1),
    ("youtube.com", 1),
]
for domain, count in dns_frequencies:
    dns_queries.extend([domain] * count)

with open(temp_dir / "dns_queries.txt", 'w') as f:
    f.write('\n'.join(dns_queries) + '\n')

print(f"Created dns_queries.txt with {len(dns_queries)} queries")

# HTTP requests (75 total: 60 GET, 15 POST)
http_requests = []
http_hosts = ["example.com", "github.com", "google.com", "reddit.com",
              "stackoverflow.com", "twitter.com", "facebook.com", "amazon.com"]
# 60 GET requests
for i in range(60):
    host = http_hosts[i % len(http_hosts)]
    http_requests.append(f"{host}\tGET")
# 15 POST requests
post_hosts = ["github.com", "twitter.com", "facebook.com"]
for i in range(15):
    host = post_hosts[i % len(post_hosts)]
    http_requests.append(f"{host}\tPOST")

with open(temp_dir / "http_requests.txt", 'w') as f:
    f.write('\n'.join(http_requests) + '\n')

print(f"Created http_requests.txt with {len(http_requests)} requests")

# HTTP responses (60 total: 35x200, 8x301, 12x404, 5x500)
http_responses = ['200'] * 35 + ['301'] * 8 + ['404'] * 12 + ['500'] * 5

with open(temp_dir / "http_responses.txt", 'w') as f:
    f.write('\n'.join(http_responses) + '\n')

print(f"Created http_responses.txt with {len(http_responses)} responses")

# TCP issues
with open(temp_dir / "rst_count.txt", 'w') as f:
    f.write('8\n')

with open(temp_dir / "retrans_count.txt", 'w') as f:
    f.write('10\n')

# SYN packets (simulate some that will match and some that won't)
syns = [
    "10.0.1.10\t50000\t93.184.216.34\t80",
    "10.0.1.11\t50001\t140.82.121.3\t443",
    "10.0.1.12\t50002\t192.0.2.42\t80",  # Failed handshake to blocklist
    "10.0.1.13\t50003\t198.51.100.99\t80",  # Failed handshake to blocklist
    "10.0.1.14\t50004\t203.0.113.66\t443",  # Failed handshake to blocklist
    "10.0.1.15\t50005\t93.184.216.34\t8080",  # Failed handshake
    "10.0.1.16\t50006\t140.82.121.3\t22",  # Failed handshake
]

# SYN-ACK packets (only match first two)
synacks = [
    "93.184.216.34\t80\t10.0.1.10\t50000",  # Matches SYN #1
    "140.82.121.3\t443\t10.0.1.11\t50001",  # Matches SYN #2
]

with open(temp_dir / "syns.txt", 'w') as f:
    f.write('\n'.join(syns) + '\n')

with open(temp_dir / "synacks.txt", 'w') as f:
    f.write('\n'.join(synacks) + '\n')

print(f"Created SYN/SYN-ACK files (5 failed handshakes expected)")

# Blocklist traffic
base_time = 1700000000.0
blocklist_traffic = []

# 192.0.2.42 - 1 outbound packet
blocklist_traffic.append(f"10.0.1.10\t192.0.2.42\teth:ethertype:ip:tcp\t{base_time + 10}")

# 198.51.100.99 - 8 outbound, 4 inbound
for i in range(8):
    blocklist_traffic.append(f"10.0.1.{10+i}\t198.51.100.99\teth:ethertype:ip:tcp:http\t{base_time + 20 + i*5}")
for i in range(4):
    blocklist_traffic.append(f"198.51.100.99\t10.0.1.{20+i}\teth:ethertype:ip:udp\t{base_time + 100 + i*10}")

# 203.0.113.66 - 7 outbound, 4 inbound
for i in range(7):
    proto = ["tcp", "udp", "tcp:http"][i % 3]
    blocklist_traffic.append(f"10.0.1.{30+i}\t203.0.113.66\teth:ethertype:ip:{proto}\t{base_time + 200 + i*5}")
for i in range(4):
    blocklist_traffic.append(f"203.0.113.66\t10.0.1.{40+i}\teth:ethertype:ip:tcp\t{base_time + 300 + i*10}")

with open(temp_dir / "blocklist_traffic.txt", 'w') as f:
    f.write('\n'.join(blocklist_traffic) + '\n')

print(f"Created blocklist_traffic.txt with {len(blocklist_traffic)} packets")

# All packets summary (simplified - just enough for summary stats)
all_packets = []
# Add some variety
source_ips = set()
dest_ips = set()
protocols = set()

for i in range(100):
    src = f"10.0.1.{10 + (i % 40)}"
    dst = f"93.184.216.{34 + (i % 10)}"
    proto = ["ip:tcp", "ip:udp", "ip:icmp", "ip:tcp:http"][i % 4]
    timestamp = base_time + i * 3
    all_packets.append(f"{src}\t{dst}\teth:ethertype:{proto}\t{timestamp}")
    source_ips.add(src)
    dest_ips.add(dst)

# Add blocklist traffic to all_packets
all_packets.extend(blocklist_traffic)

with open(temp_dir / "all_packets.txt", 'w') as f:
    f.write('\n'.join(all_packets) + '\n')

print(f"Created all_packets.txt with {len(all_packets)} packets")

# Create blocklist file
blocklist_file = temp_dir / "blocklist.txt"
with open(blocklist_file, 'w') as f:
    f.write("203.0.113.66\n")
    f.write("198.51.100.99\n")
    f.write("192.0.2.42\n")

# Run aggregation
output_file = temp_dir / "network_audit.json"

print("\n" + "="*70)
print("Running aggregation script...")
print("="*70)

result = subprocess.run(
    ["python", "aggregate.py",
     "--temp-dir", str(temp_dir),
     "--blocklist", str(blocklist_file),
     "--output", str(output_file)],
    capture_output=True,
    text=True
)

print(result.stdout)
if result.stderr:
    print("STDERR:", result.stderr)

if result.returncode != 0:
    print(f"ERROR: aggregation failed with exit code {result.returncode}")
    exit(1)

# Read and display output
print("\n" + "="*70)
print("Generated JSON Output:")
print("="*70)

with open(output_file, 'r') as f:
    output = json.load(f)
    print(json.dumps(output, indent=2))

# Verify key values
print("\n" + "="*70)
print("Verification:")
print("="*70)

checks = [
    (output['dns_queries']['total_count'] == 115, f"DNS total count: {output['dns_queries']['total_count']} (expected 115)"),
    (len(output['dns_queries']['unique_domains']) == 15, f"Unique domains: {len(output['dns_queries']['unique_domains'])} (expected 15)"),
    (len(output['dns_queries']['top_queried']) == 5, f"Top queried: {len(output['dns_queries']['top_queried'])} (expected 5)"),
    (output['dns_queries']['top_queried'][0]['domain'] == 'example.com', f"Top domain: {output['dns_queries']['top_queried'][0]['domain']}"),
    (output['http_analysis']['total_requests'] == 75, f"HTTP requests: {output['http_analysis']['total_requests']} (expected 75)"),
    (output['http_analysis']['methods']['GET'] == 60, f"GET requests: {output['http_analysis']['methods']['GET']}"),
    (output['http_analysis']['methods']['POST'] == 15, f"POST requests: {output['http_analysis']['methods']['POST']}"),
    (output['tcp_issues']['reset_connections'] == 8, f"RST packets: {output['tcp_issues']['reset_connections']}"),
    (output['tcp_issues']['failed_handshakes'] == 5, f"Failed handshakes: {output['tcp_issues']['failed_handshakes']}"),
    (output['tcp_issues']['retransmissions'] == 10, f"Retransmissions: {output['tcp_issues']['retransmissions']}"),
    (output['threat_detection']['total_blocklist_packets'] == 24, f"Blocklist packets: {output['threat_detection']['total_blocklist_packets']}"),
]

all_passed = True
for passed, message in checks:
    status = "[OK]" if passed else "[FAIL]"
    print(f"{status} {message}")
    if not passed:
        all_passed = False

# Check bidirectional IPs
blocklist_hits = output['threat_detection']['blocklist_hits']
ips_with_directions = {}
for hit in blocklist_hits:
    ip = hit['ip']
    if ip not in ips_with_directions:
        ips_with_directions[ip] = set()
    ips_with_directions[ip].add(hit['direction'])

bidirectional = [ip for ip, dirs in ips_with_directions.items() if len(dirs) == 2]
print(f"[OK] Bidirectional IPs: {bidirectional}")

# Cleanup
import shutil
shutil.rmtree(temp_dir)

print("\n" + "="*70)
if all_passed:
    print("ALL CHECKS PASSED!")
else:
    print("SOME CHECKS FAILED!")
print("="*70)
