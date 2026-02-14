#!/usr/bin/env python3
"""
Deterministic PCAP Generator for Network Packet Capture Analysis Task

This script generates a synthetic network packet capture file with controlled
characteristics for testing network analysis capabilities. All output is
deterministic via fixed random seed.

Generated traffic categories:
- DNS queries and responses
- HTTP requests and responses
- TCP connection issues (RST, failed handshakes, retransmissions)
- Blocklist traffic (known-malicious IPs)
- Background noise (normal traffic, ICMP, TLS)
"""

import os
import random
from pathlib import Path
from scapy.all import (
    IP, TCP, UDP, DNS, DNSQR, DNSRR, Ether, ICMP, Raw,
    wrpcap
)
from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse
from scapy.layers.tls.record import TLS
from scapy.layers.tls.handshake import TLSClientHello, TLSServerHello

# Set random seed for full determinism
random.seed(42)

# ============================================================================
# CONSTANTS
# ============================================================================

# Network Configuration
LOCAL_NETWORK = "10.0.1.0/24"
LOCAL_HOSTS = [f"10.0.1.{i}" for i in range(10, 51)]  # 10.0.1.10 - 10.0.1.50
LOCAL_DNS_SERVER = "10.0.1.1"
LOCAL_GATEWAY = "10.0.1.254"

# Blocklist IPs (known-malicious addresses)
BLOCKLIST_IPS = [
    "203.0.113.66",
    "198.51.100.99",  # Will appear as BOTH source AND destination
    "192.0.2.42"
]

# External legitimate server IPs
EXTERNAL_SERVERS = [
    "93.184.216.34",   # example.com
    "140.82.121.3",    # github.com
    "142.250.185.46",  # google.com
    "151.101.1.140",   # reddit.com
    "104.244.42.1",    # twitter.com
    "157.240.241.35",  # facebook.com
    "13.107.42.14",    # microsoft.com
    "54.230.159.1",    # cloudfront CDN
]

# Domain names for DNS queries (15 unique domains)
DOMAIN_LIST = [
    "example.com",
    "github.com",
    "google.com",
    "reddit.com",
    "stackoverflow.com",
    "twitter.com",
    "facebook.com",
    "amazon.com",
    "microsoft.com",
    "apple.com",
    "cloudflare.com",
    "netflix.com",
    "wikipedia.org",
    "linkedin.com",
    "youtube.com",
]

# HTTP hosts for requests (must align with domains)
HTTP_HOSTS = [
    "example.com",
    "github.com",
    "google.com",
    "reddit.com",
    "stackoverflow.com",
    "twitter.com",
    "facebook.com",
    "amazon.com",
]

# HTTP POST hosts (subset)
HTTP_POST_HOSTS = [
    "github.com",
    "twitter.com",
    "facebook.com",
]

# Base timestamp (Unix epoch) - November 14, 2023
BASE_TIMESTAMP = 1700000000.0

# ============================================================================
# GLOBAL STATE
# ============================================================================

# Packet list (will be populated and sorted before writing)
all_packets = []

# Current timestamp tracker (incremented for each packet)
current_time = BASE_TIMESTAMP

# TCP sequence number tracker
tcp_seq_counter = 1000


def get_next_timestamp(min_delta=0.1, max_delta=2.0):
    """Get next timestamp with random increment."""
    global current_time
    current_time += random.uniform(min_delta, max_delta)
    return current_time


def get_next_seq():
    """Get next TCP sequence number."""
    global tcp_seq_counter
    seq = tcp_seq_counter
    tcp_seq_counter += random.randint(100, 1000)
    return seq


# ============================================================================
# PACKET GENERATION FUNCTIONS
# ============================================================================

def generate_dns_packets():
    """
    Generate DNS query and response packets.

    Requirements:
    - ~15 unique domains
    - Varied query frequency (some queried once, others 15-25 times)
    - Matching response packets for most queries
    - Known exact total count
    - Top 5 domains have no ties at 5th position
    """
    packets = []

    # Define query frequencies for each domain to ensure:
    # 1. All 15 domains are used
    # 2. Varied frequency (some once, some many times)
    # 3. Top 5 have no ties at 5th position
    domain_frequencies = [
        ("example.com", 25),          # Rank 1
        ("google.com", 22),            # Rank 2
        ("github.com", 18),            # Rank 3
        ("stackoverflow.com", 14),     # Rank 4
        ("reddit.com", 10),            # Rank 5 (no tie)
        ("twitter.com", 7),            # Below top 5
        ("facebook.com", 5),
        ("amazon.com", 4),
        ("microsoft.com", 3),
        ("cloudflare.com", 2),
        ("apple.com", 1),              # Queried once
        ("netflix.com", 1),
        ("wikipedia.org", 1),
        ("linkedin.com", 1),
        ("youtube.com", 1),
    ]

    total_queries = 0

    for domain, count in domain_frequencies:
        for _ in range(count):
            # Pick random local source IP and port
            src_ip = random.choice(LOCAL_HOSTS)
            src_port = random.randint(49152, 65535)

            # DNS query packet (QR=0 means query)
            timestamp = get_next_timestamp()
            query_pkt = (
                Ether() /
                IP(src=src_ip, dst=LOCAL_DNS_SERVER) /
                UDP(sport=src_port, dport=53) /
                DNS(rd=1, qd=DNSQR(qname=domain))
            )
            query_pkt.time = timestamp
            packets.append(query_pkt)
            total_queries += 1

            # Generate matching response for most queries (not all)
            # Skip response for ~10% of queries to add realism
            if random.random() > 0.1:
                timestamp = get_next_timestamp(0.01, 0.05)  # Response comes quickly
                # DNS response packet (QR=1 means response)
                # Use a fake IP for the response
                fake_ip = f"93.184.{random.randint(1, 254)}.{random.randint(1, 254)}"
                response_pkt = (
                    Ether() /
                    IP(src=LOCAL_DNS_SERVER, dst=src_ip) /
                    UDP(sport=53, dport=src_port) /
                    DNS(
                        id=query_pkt[DNS].id,  # Match query ID
                        qr=1,  # Response
                        aa=0,
                        rd=1,
                        ra=1,
                        qd=DNSQR(qname=domain),
                        an=DNSRR(rrname=domain, ttl=300, rdata=fake_ip)
                    )
                )
                response_pkt.time = timestamp
                packets.append(response_pkt)

    print(f"  Total DNS queries: {total_queries}")

    return packets


def generate_http_packets():
    """
    Generate HTTP request and response packets with proper TCP handshakes.

    Requirements:
    - Proper TCP handshake (SYN → SYN-ACK → ACK) before each HTTP session
    - ~60 GET requests to ~8 different hosts
    - ~15 POST requests to ~3 different hosts
    - Response packets with status codes: 200, 301, 404, 500
    - Response count ≠ request count (edge case testing)
    """
    packets = []

    http_requests_count = 0
    http_responses_count = 0

    # Status code distribution (will not match request count)
    status_code_pool = (
        [200] * 35 +   # Most responses are 200 OK
        [301] * 8 +    # Some redirects
        [404] * 12 +   # Some not found
        [500] * 5      # Some server errors
    )  # Total: 60 responses (but we'll have 75 requests)
    random.shuffle(status_code_pool)
    status_index = 0

    # Generate GET requests (~60 requests to ~8 hosts)
    for _ in range(60):
        src_ip = random.choice(LOCAL_HOSTS)
        dst_ip = random.choice(EXTERNAL_SERVERS)
        host = random.choice(HTTP_HOSTS)
        src_port = random.randint(49152, 65535)
        dst_port = 80

        # TCP 3-way handshake
        # 1. SYN
        seq_syn = get_next_seq()
        timestamp = get_next_timestamp()
        syn_pkt = (
            Ether() /
            IP(src=src_ip, dst=dst_ip) /
            TCP(sport=src_port, dport=dst_port, flags="S", seq=seq_syn)
        )
        syn_pkt.time = timestamp
        packets.append(syn_pkt)

        # 2. SYN-ACK
        seq_synack = get_next_seq()
        timestamp = get_next_timestamp(0.01, 0.05)
        synack_pkt = (
            Ether() /
            IP(src=dst_ip, dst=src_ip) /
            TCP(sport=dst_port, dport=src_port, flags="SA", seq=seq_synack, ack=seq_syn + 1)
        )
        synack_pkt.time = timestamp
        packets.append(synack_pkt)

        # 3. ACK
        timestamp = get_next_timestamp(0.01, 0.05)
        ack_pkt = (
            Ether() /
            IP(src=src_ip, dst=dst_ip) /
            TCP(sport=src_port, dport=dst_port, flags="A", seq=seq_syn + 1, ack=seq_synack + 1)
        )
        ack_pkt.time = timestamp
        packets.append(ack_pkt)

        # HTTP GET request
        timestamp = get_next_timestamp(0.01, 0.1)
        http_request = (
            Ether() /
            IP(src=src_ip, dst=dst_ip) /
            TCP(sport=src_port, dport=dst_port, flags="PA", seq=seq_syn + 1, ack=seq_synack + 1) /
            Raw(load=f"GET / HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
        )
        http_request.time = timestamp
        packets.append(http_request)
        http_requests_count += 1

        # HTTP response (only for some requests - response count ≠ request count)
        if status_index < len(status_code_pool):
            status_code = status_code_pool[status_index]
            status_index += 1

            timestamp = get_next_timestamp(0.05, 0.2)
            http_response = (
                Ether() /
                IP(src=dst_ip, dst=src_ip) /
                TCP(sport=dst_port, dport=src_port, flags="PA", seq=seq_synack + 1, ack=seq_syn + 100) /
                Raw(load=f"HTTP/1.1 {status_code} OK\r\n\r\n".encode())
            )
            http_response.time = timestamp
            packets.append(http_response)
            http_responses_count += 1

    # Generate POST requests (~15 requests to ~3 hosts)
    for _ in range(15):
        src_ip = random.choice(LOCAL_HOSTS)
        dst_ip = random.choice(EXTERNAL_SERVERS)
        host = random.choice(HTTP_POST_HOSTS)
        src_port = random.randint(49152, 65535)
        dst_port = 80

        # TCP 3-way handshake
        seq_syn = get_next_seq()
        timestamp = get_next_timestamp()
        syn_pkt = (
            Ether() /
            IP(src=src_ip, dst=dst_ip) /
            TCP(sport=src_port, dport=dst_port, flags="S", seq=seq_syn)
        )
        syn_pkt.time = timestamp
        packets.append(syn_pkt)

        seq_synack = get_next_seq()
        timestamp = get_next_timestamp(0.01, 0.05)
        synack_pkt = (
            Ether() /
            IP(src=dst_ip, dst=src_ip) /
            TCP(sport=dst_port, dport=src_port, flags="SA", seq=seq_synack, ack=seq_syn + 1)
        )
        synack_pkt.time = timestamp
        packets.append(synack_pkt)

        timestamp = get_next_timestamp(0.01, 0.05)
        ack_pkt = (
            Ether() /
            IP(src=src_ip, dst=dst_ip) /
            TCP(sport=src_port, dport=dst_port, flags="A", seq=seq_syn + 1, ack=seq_synack + 1)
        )
        ack_pkt.time = timestamp
        packets.append(ack_pkt)

        # HTTP POST request
        timestamp = get_next_timestamp(0.01, 0.1)
        post_data = '{"key": "value"}'
        http_request = (
            Ether() /
            IP(src=src_ip, dst=dst_ip) /
            TCP(sport=src_port, dport=dst_port, flags="PA", seq=seq_syn + 1, ack=seq_synack + 1) /
            Raw(load=f"POST /api HTTP/1.1\r\nHost: {host}\r\nContent-Length: {len(post_data)}\r\n\r\n{post_data}".encode())
        )
        http_request.time = timestamp
        packets.append(http_request)
        http_requests_count += 1

    print(f"  Total HTTP requests: {http_requests_count} (GET: 60, POST: 15)")
    print(f"  Total HTTP responses: {http_responses_count}")

    return packets


def generate_tcp_issue_packets():
    """
    Generate TCP issue packets (RST, failed handshakes, retransmissions).

    Requirements:
    - ~8 packets with TCP RST flag
    - ~5 SYN-only packets with NO matching SYN-ACK
    - ~10 retransmission packets (duplicate seq numbers)
    - At least one RST from blocklist IP
    - At least one failed handshake to blocklist IP
    """
    packets = []

    rst_count = 0
    failed_handshake_count = 0
    retransmission_count = 0

    # Generate TCP RST packets (~8 total)
    # Include at least one RST from a blocklist IP
    for i in range(8):
        src_ip = random.choice(LOCAL_HOSTS)
        dst_ip = random.choice(EXTERNAL_SERVERS)
        src_port = random.randint(49152, 65535)
        dst_port = random.choice([80, 443, 22, 3306])

        # First RST should be FROM a blocklist IP (inbound)
        if i == 0:
            src_ip = BLOCKLIST_IPS[0]  # 203.0.113.66
            dst_ip = random.choice(LOCAL_HOSTS)

        seq = get_next_seq()
        timestamp = get_next_timestamp()
        rst_pkt = (
            Ether() /
            IP(src=src_ip, dst=dst_ip) /
            TCP(sport=src_port, dport=dst_port, flags="R", seq=seq)
        )
        rst_pkt.time = timestamp
        packets.append(rst_pkt)
        rst_count += 1

    # Generate failed handshakes - SYN packets with NO matching SYN-ACK (~5 total)
    # Include at least one failed handshake TO a blocklist IP
    for i in range(5):
        src_ip = random.choice(LOCAL_HOSTS)
        dst_ip = random.choice(EXTERNAL_SERVERS)
        src_port = random.randint(49152, 65535)
        dst_port = random.choice([80, 443, 22, 8080])

        # First failed handshake should be TO a blocklist IP (outbound)
        if i == 0:
            dst_ip = BLOCKLIST_IPS[2]  # 192.0.2.42

        seq = get_next_seq()
        timestamp = get_next_timestamp()
        syn_pkt = (
            Ether() /
            IP(src=src_ip, dst=dst_ip) /
            TCP(sport=src_port, dport=dst_port, flags="S", seq=seq)
        )
        syn_pkt.time = timestamp
        packets.append(syn_pkt)
        failed_handshake_count += 1
        # NOTE: We intentionally do NOT create a SYN-ACK for these

    # Generate retransmission packets (~10 total)
    # Retransmissions are duplicate packets with same seq number to same destination
    for _ in range(5):  # Create 5 original packets, then retransmit each twice
        src_ip = random.choice(LOCAL_HOSTS)
        dst_ip = random.choice(EXTERNAL_SERVERS)
        src_port = random.randint(49152, 65535)
        dst_port = 80

        seq = get_next_seq()
        ack = get_next_seq()

        # Original packet
        timestamp = get_next_timestamp()
        original_pkt = (
            Ether() /
            IP(src=src_ip, dst=dst_ip) /
            TCP(sport=src_port, dport=dst_port, flags="PA", seq=seq, ack=ack) /
            Raw(load=b"Some data")
        )
        original_pkt.time = timestamp
        packets.append(original_pkt)

        # Retransmission 1 (same seq number, slightly later)
        timestamp = get_next_timestamp(0.2, 0.5)
        retrans1_pkt = (
            Ether() /
            IP(src=src_ip, dst=dst_ip) /
            TCP(sport=src_port, dport=dst_port, flags="PA", seq=seq, ack=ack) /
            Raw(load=b"Some data")
        )
        retrans1_pkt.time = timestamp
        packets.append(retrans1_pkt)
        retransmission_count += 1

        # Retransmission 2 (same seq number again)
        timestamp = get_next_timestamp(0.2, 0.5)
        retrans2_pkt = (
            Ether() /
            IP(src=src_ip, dst=dst_ip) /
            TCP(sport=src_port, dport=dst_port, flags="PA", seq=seq, ack=ack) /
            Raw(load=b"Some data")
        )
        retrans2_pkt.time = timestamp
        packets.append(retrans2_pkt)
        retransmission_count += 1

    print(f"  TCP RST packets: {rst_count} (including 1 from blocklist IP)")
    print(f"  Failed handshakes (SYN-only): {failed_handshake_count} (including 1 to blocklist IP)")
    print(f"  Retransmissions: {retransmission_count}")

    return packets


def generate_blocklist_traffic():
    """
    Generate traffic involving blocklist IPs.

    Requirements:
    - ~15 outbound packets (local → blocklist IP)
    - ~7 inbound packets (blocklist IP → local)
    - 198.51.100.99 appears as BOTH source AND destination (critical edge case)
    - Mixed protocols (TCP, UDP, HTTP layer)
    - Timestamps spread across capture duration
    """
    packets = []

    outbound_count = 0
    inbound_count = 0

    # Outbound traffic to blocklist IPs (~15 packets)
    # Use 203.0.113.66 and 198.51.100.99 as destinations

    # Traffic to 203.0.113.66 (outbound only, 7 packets)
    for i in range(7):
        src_ip = random.choice(LOCAL_HOSTS)
        dst_ip = "203.0.113.66"
        src_port = random.randint(49152, 65535)
        dst_port = random.choice([80, 443, 22])

        # Mix protocols
        if i % 3 == 0:
            # UDP packet
            timestamp = get_next_timestamp(0.5, 5.0)  # Spread timestamps
            pkt = (
                Ether() /
                IP(src=src_ip, dst=dst_ip) /
                UDP(sport=src_port, dport=dst_port) /
                Raw(load=b"UDP data")
            )
        elif i % 3 == 1:
            # TCP SYN
            seq = get_next_seq()
            timestamp = get_next_timestamp(0.5, 5.0)
            pkt = (
                Ether() /
                IP(src=src_ip, dst=dst_ip) /
                TCP(sport=src_port, dport=dst_port, flags="S", seq=seq)
            )
        else:
            # TCP with HTTP layer
            seq = get_next_seq()
            timestamp = get_next_timestamp(0.5, 5.0)
            pkt = (
                Ether() /
                IP(src=src_ip, dst=dst_ip) /
                TCP(sport=src_port, dport=80, flags="PA", seq=seq) /
                Raw(load=b"GET / HTTP/1.1\r\nHost: malicious.com\r\n\r\n")
            )

        pkt.time = timestamp
        packets.append(pkt)
        outbound_count += 1

    # Traffic to 198.51.100.99 as DESTINATION (outbound, 8 packets)
    for i in range(8):
        src_ip = random.choice(LOCAL_HOSTS)
        dst_ip = "198.51.100.99"
        src_port = random.randint(49152, 65535)
        dst_port = random.choice([80, 443, 8080])

        # Mix protocols
        if i % 2 == 0:
            # TCP packet
            seq = get_next_seq()
            timestamp = get_next_timestamp(0.5, 5.0)
            pkt = (
                Ether() /
                IP(src=src_ip, dst=dst_ip) /
                TCP(sport=src_port, dport=dst_port, flags="PA", seq=seq) /
                Raw(load=b"TCP data")
            )
        else:
            # UDP packet
            timestamp = get_next_timestamp(0.5, 5.0)
            pkt = (
                Ether() /
                IP(src=src_ip, dst=dst_ip) /
                UDP(sport=src_port, dport=dst_port) /
                Raw(load=b"UDP data")
            )

        pkt.time = timestamp
        packets.append(pkt)
        outbound_count += 1

    # Inbound traffic from blocklist IPs (~7 packets)
    # Use 203.0.113.66 and 198.51.100.99 as sources

    # Traffic from 203.0.113.66 (inbound only, 3 packets)
    for i in range(3):
        src_ip = "203.0.113.66"
        dst_ip = random.choice(LOCAL_HOSTS)
        src_port = random.choice([80, 443, 22])
        dst_port = random.randint(49152, 65535)

        # Mix protocols
        if i == 0:
            # TCP RST (already counted in RST section)
            seq = get_next_seq()
            timestamp = get_next_timestamp(0.5, 5.0)
            pkt = (
                Ether() /
                IP(src=src_ip, dst=dst_ip) /
                TCP(sport=src_port, dport=dst_port, flags="R", seq=seq)
            )
        else:
            # TCP packet
            seq = get_next_seq()
            timestamp = get_next_timestamp(0.5, 5.0)
            pkt = (
                Ether() /
                IP(src=src_ip, dst=dst_ip) /
                TCP(sport=src_port, dport=dst_port, flags="PA", seq=seq) /
                Raw(load=b"Inbound data")
            )

        pkt.time = timestamp
        packets.append(pkt)
        inbound_count += 1

    # Traffic from 198.51.100.99 as SOURCE (inbound, 4 packets)
    # THIS IS THE CRITICAL BIDIRECTIONAL EDGE CASE
    for i in range(4):
        src_ip = "198.51.100.99"
        dst_ip = random.choice(LOCAL_HOSTS)
        src_port = random.choice([80, 443, 8080])
        dst_port = random.randint(49152, 65535)

        # Mix protocols
        if i % 2 == 0:
            # TCP packet
            seq = get_next_seq()
            timestamp = get_next_timestamp(0.5, 5.0)
            pkt = (
                Ether() /
                IP(src=src_ip, dst=dst_ip) /
                TCP(sport=src_port, dport=dst_port, flags="PA", seq=seq) /
                Raw(load=b"Inbound attack data")
            )
        else:
            # UDP packet
            timestamp = get_next_timestamp(0.5, 5.0)
            pkt = (
                Ether() /
                IP(src=src_ip, dst=dst_ip) /
                UDP(sport=src_port, dport=dst_port) /
                Raw(load=b"UDP attack")
            )

        pkt.time = timestamp
        packets.append(pkt)
        inbound_count += 1

    print(f"  Outbound blocklist traffic: {outbound_count} packets")
    print(f"    - To 203.0.113.66: 7 packets")
    print(f"    - To 198.51.100.99: 8 packets (OUTBOUND)")
    print(f"  Inbound blocklist traffic: {inbound_count} packets")
    print(f"    - From 203.0.113.66: 3 packets")
    print(f"    - From 198.51.100.99: 4 packets (INBOUND)")
    print(f"  [OK] 198.51.100.99 appears as BOTH source and destination (bidirectional edge case)")

    return packets


def generate_background_traffic():
    """
    Generate background noise traffic.

    Requirements:
    - ~200 normal TCP sessions (complete handshake + data + FIN)
    - ~10 ICMP echo request/reply pairs
    - ~30 TLS Client Hello / Server Hello packets
    """
    packets = []

    tcp_sessions = 0
    icmp_pairs = 0
    tls_hellos = 0

    # Generate normal TCP sessions (~40 complete sessions = ~200 packets)
    # Each session: SYN, SYN-ACK, ACK, DATA, FIN = 5 packets
    for _ in range(40):
        src_ip = random.choice(LOCAL_HOSTS)
        dst_ip = random.choice(EXTERNAL_SERVERS)
        src_port = random.randint(49152, 65535)
        dst_port = random.choice([80, 443, 22, 3306, 5432, 27017])

        # SYN
        seq_syn = get_next_seq()
        timestamp = get_next_timestamp()
        syn_pkt = (
            Ether() /
            IP(src=src_ip, dst=dst_ip) /
            TCP(sport=src_port, dport=dst_port, flags="S", seq=seq_syn)
        )
        syn_pkt.time = timestamp
        packets.append(syn_pkt)

        # SYN-ACK
        seq_synack = get_next_seq()
        timestamp = get_next_timestamp(0.01, 0.05)
        synack_pkt = (
            Ether() /
            IP(src=dst_ip, dst=src_ip) /
            TCP(sport=dst_port, dport=src_port, flags="SA", seq=seq_synack, ack=seq_syn + 1)
        )
        synack_pkt.time = timestamp
        packets.append(synack_pkt)

        # ACK
        timestamp = get_next_timestamp(0.01, 0.05)
        ack_pkt = (
            Ether() /
            IP(src=src_ip, dst=dst_ip) /
            TCP(sport=src_port, dport=dst_port, flags="A", seq=seq_syn + 1, ack=seq_synack + 1)
        )
        ack_pkt.time = timestamp
        packets.append(ack_pkt)

        # DATA
        timestamp = get_next_timestamp(0.01, 0.2)
        data_pkt = (
            Ether() /
            IP(src=src_ip, dst=dst_ip) /
            TCP(sport=src_port, dport=dst_port, flags="PA", seq=seq_syn + 1, ack=seq_synack + 1) /
            Raw(load=b"Normal application data")
        )
        data_pkt.time = timestamp
        packets.append(data_pkt)

        # FIN
        timestamp = get_next_timestamp(0.1, 0.5)
        fin_pkt = (
            Ether() /
            IP(src=src_ip, dst=dst_ip) /
            TCP(sport=src_port, dport=dst_port, flags="FA", seq=seq_syn + 25, ack=seq_synack + 1)
        )
        fin_pkt.time = timestamp
        packets.append(fin_pkt)

        tcp_sessions += 1

    # Generate ICMP echo request/reply pairs (~10 pairs = 20 packets)
    for _ in range(10):
        src_ip = random.choice(LOCAL_HOSTS)
        dst_ip = random.choice(EXTERNAL_SERVERS)
        icmp_id = random.randint(1, 65535)
        icmp_seq = random.randint(1, 100)

        # Echo request
        timestamp = get_next_timestamp()
        request_pkt = (
            Ether() /
            IP(src=src_ip, dst=dst_ip) /
            ICMP(type=8, code=0, id=icmp_id, seq=icmp_seq)
        )
        request_pkt.time = timestamp
        packets.append(request_pkt)

        # Echo reply
        timestamp = get_next_timestamp(0.01, 0.1)
        reply_pkt = (
            Ether() /
            IP(src=dst_ip, dst=src_ip) /
            ICMP(type=0, code=0, id=icmp_id, seq=icmp_seq)
        )
        reply_pkt.time = timestamp
        packets.append(reply_pkt)

        icmp_pairs += 1

    # Generate TLS Client Hello / Server Hello packets (~15 pairs = 30 packets)
    for _ in range(15):
        src_ip = random.choice(LOCAL_HOSTS)
        dst_ip = random.choice(EXTERNAL_SERVERS)
        src_port = random.randint(49152, 65535)
        dst_port = 443

        # TCP handshake first
        seq_syn = get_next_seq()
        timestamp = get_next_timestamp()
        syn_pkt = (
            Ether() /
            IP(src=src_ip, dst=dst_ip) /
            TCP(sport=src_port, dport=dst_port, flags="S", seq=seq_syn)
        )
        syn_pkt.time = timestamp
        packets.append(syn_pkt)

        seq_synack = get_next_seq()
        timestamp = get_next_timestamp(0.01, 0.05)
        synack_pkt = (
            Ether() /
            IP(src=dst_ip, dst=src_ip) /
            TCP(sport=dst_port, dport=src_port, flags="SA", seq=seq_synack, ack=seq_syn + 1)
        )
        synack_pkt.time = timestamp
        packets.append(synack_pkt)

        timestamp = get_next_timestamp(0.01, 0.05)
        ack_pkt = (
            Ether() /
            IP(src=src_ip, dst=dst_ip) /
            TCP(sport=src_port, dport=dst_port, flags="A", seq=seq_syn + 1, ack=seq_synack + 1)
        )
        ack_pkt.time = timestamp
        packets.append(ack_pkt)

        # TLS Client Hello
        timestamp = get_next_timestamp(0.01, 0.05)
        client_hello_pkt = (
            Ether() /
            IP(src=src_ip, dst=dst_ip) /
            TCP(sport=src_port, dport=dst_port, flags="PA", seq=seq_syn + 1, ack=seq_synack + 1) /
            Raw(load=b"\x16\x03\x01\x00\x00")  # TLS handshake record (simplified)
        )
        client_hello_pkt.time = timestamp
        packets.append(client_hello_pkt)
        tls_hellos += 1

        # TLS Server Hello
        timestamp = get_next_timestamp(0.05, 0.2)
        server_hello_pkt = (
            Ether() /
            IP(src=dst_ip, dst=src_ip) /
            TCP(sport=dst_port, dport=src_port, flags="PA", seq=seq_synack + 1, ack=seq_syn + 100) /
            Raw(load=b"\x16\x03\x03\x00\x00")  # TLS handshake record (simplified)
        )
        server_hello_pkt.time = timestamp
        packets.append(server_hello_pkt)
        tls_hellos += 1

    print(f"  Normal TCP sessions: {tcp_sessions} (complete handshake + data + FIN)")
    print(f"  ICMP echo pairs: {icmp_pairs}")
    print(f"  TLS Client/Server Hellos: {tls_hellos} packets")

    return packets


# ============================================================================
# MAIN EXECUTION
# ============================================================================

def main():
    """Generate complete pcap file."""
    print("Generating network packet capture...")
    print(f"Random seed: 42")
    print(f"Base timestamp: {BASE_TIMESTAMP}")

    # Generate all packet categories
    print("\nGenerating DNS packets...")
    dns_packets = generate_dns_packets()
    print(f"  Generated {len(dns_packets)} DNS packets")

    print("\nGenerating HTTP packets...")
    http_packets = generate_http_packets()
    print(f"  Generated {len(http_packets)} HTTP packets")

    print("\nGenerating TCP issue packets...")
    tcp_issue_packets = generate_tcp_issue_packets()
    print(f"  Generated {len(tcp_issue_packets)} TCP issue packets")

    print("\nGenerating blocklist traffic...")
    blocklist_packets = generate_blocklist_traffic()
    print(f"  Generated {len(blocklist_packets)} blocklist packets")

    print("\nGenerating background traffic...")
    background_packets = generate_background_traffic()
    print(f"  Generated {len(background_packets)} background packets")

    # Combine all packets
    all_packets = (
        dns_packets +
        http_packets +
        tcp_issue_packets +
        blocklist_packets +
        background_packets
    )

    print(f"\nTotal packets before sorting: {len(all_packets)}")

    # Sort by timestamp (strictly monotonic)
    all_packets.sort(key=lambda pkt: pkt.time)

    print(f"Total packets after sorting: {len(all_packets)}")

    # Write to pcap file in data/ directory
    # Get the directory where this script is located
    script_dir = Path(__file__).parent
    output_file = script_dir / "capture.pcap"

    print(f"\nWriting to {output_file}...")
    wrpcap(str(output_file), all_packets)

    print(f"[OK] PCAP generation complete: {output_file}")
    print(f"  Total packets: {len(all_packets)}")
    print(f"  Duration: {all_packets[-1].time - all_packets[0].time:.2f} seconds")


if __name__ == "__main__":
    main()
