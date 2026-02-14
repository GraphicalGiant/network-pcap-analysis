#!/usr/bin/env python3
"""
Aggregation script for Network Packet Capture Analysis.

Reads tshark extraction outputs and produces a structured JSON report
with DNS queries, HTTP analysis, TCP issues, threat detection, and summary.
"""

import argparse
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path


def load_lines(filepath):
    """Load non-empty lines from a file."""
    with open(filepath, 'r') as f:
        return [line.strip() for line in f if line.strip()]


def aggregate_dns(temp_dir):
    """
    Aggregate DNS query data.

    Returns:
        - total_count: Total number of DNS queries
        - unique_domains: Alphabetically sorted list of unique domains
        - top_queried: Top 5 domains by frequency (descending)
    """
    dns_queries = load_lines(temp_dir / "dns_queries.txt")

    # Count frequency of each domain
    domain_counts = Counter(dns_queries)

    # Get unique domains (sorted alphabetically)
    unique_domains = sorted(domain_counts.keys())

    # Get top 5 by frequency (descending by count)
    top_5 = domain_counts.most_common(5)
    top_queried = [
        {"domain": domain, "count": count}
        for domain, count in top_5
    ]

    return {
        "total_count": len(dns_queries),
        "unique_domains": unique_domains,
        "top_queried": top_queried
    }


def aggregate_http(temp_dir):
    """
    Aggregate HTTP request and response data.

    Returns:
        - total_requests: Total number of HTTP requests
        - unique_hosts: Alphabetically sorted list of unique host headers
        - methods: Dictionary mapping method (uppercase) to count
        - status_codes: Dictionary mapping status code (string) to count
    """
    # Parse HTTP requests (format: host \t method)
    http_requests = load_lines(temp_dir / "http_requests.txt")

    hosts = []
    methods = []

    for line in http_requests:
        parts = line.split('\t')
        if len(parts) == 2:
            host, method = parts
            hosts.append(host)
            methods.append(method.upper())  # Ensure uppercase

    # Parse HTTP responses (format: status_code)
    http_responses = load_lines(temp_dir / "http_responses.txt")
    status_codes = [code for code in http_responses if code]

    # Count methods and status codes
    method_counts = Counter(methods)
    status_counts = Counter(status_codes)

    return {
        "total_requests": len(http_requests),
        "unique_hosts": sorted(set(hosts)),
        "methods": dict(method_counts),
        "status_codes": {str(k): v for k, v in status_counts.items()}  # Keys as strings
    }


def aggregate_tcp_issues(temp_dir):
    """
    Aggregate TCP issue data.

    Returns:
        - reset_connections: Count of TCP RST packets
        - failed_handshakes: Count of SYN packets with no matching SYN-ACK
        - retransmissions: Count of TCP retransmissions
    """
    # Read counts
    rst_count = int(load_lines(temp_dir / "rst_count.txt")[0])
    retrans_count = int(load_lines(temp_dir / "retrans_count.txt")[0])

    # Detect failed handshakes
    # A failed handshake is a SYN with no matching SYN-ACK
    # SYN format: src_ip \t src_port \t dst_ip \t dst_port
    # SYN-ACK format: src_ip \t src_port \t dst_ip \t dst_port
    # To match: SYN(A→B) matches SYN-ACK(B→A) with reversed IPs/ports

    syns = load_lines(temp_dir / "syns.txt")
    synacks = load_lines(temp_dir / "synacks.txt")

    # Parse SYN packets
    syn_tuples = set()
    for line in syns:
        parts = line.split('\t')
        if len(parts) == 4:
            src_ip, src_port, dst_ip, dst_port = parts
            syn_tuples.add((src_ip, src_port, dst_ip, dst_port))

    # Parse SYN-ACK packets (reversed to match SYNs)
    synack_reverse_tuples = set()
    for line in synacks:
        parts = line.split('\t')
        if len(parts) == 4:
            # SYN-ACK goes from server to client, so reverse to match SYN
            synack_src_ip, synack_src_port, synack_dst_ip, synack_dst_port = parts
            # Original SYN was: client → server, so match is: synack_dst → synack_src
            original_syn = (synack_dst_ip, synack_dst_port, synack_src_ip, synack_src_port)
            synack_reverse_tuples.add(original_syn)

    # Failed handshakes are SYNs with no matching SYN-ACK
    failed_handshakes = syn_tuples - synack_reverse_tuples

    return {
        "reset_connections": rst_count,
        "failed_handshakes": len(failed_handshakes),
        "retransmissions": retrans_count
    }


def aggregate_blocklist(temp_dir, blocklist_file):
    """
    Aggregate blocklist traffic data.

    Returns:
        - blocklist_hits: List of dicts with IP, direction, packet_count, protocols, first_seen, last_seen
        - total_blocklist_packets: Total count across all hits
    """
    # Read blocklist IPs
    blocklist_ips = set(load_lines(Path(blocklist_file)))

    # Parse blocklist traffic
    # Format: src_ip \t dst_ip \t protocols \t timestamp
    blocklist_traffic = load_lines(temp_dir / "blocklist_traffic.txt")

    # Group by (IP, direction)
    # Direction: "outbound" if blocklist IP is destination, "inbound" if source
    hits = defaultdict(lambda: {
        "packet_count": 0,
        "protocols": set(),
        "timestamps": []
    })

    for line in blocklist_traffic:
        parts = line.split('\t')
        if len(parts) == 4:
            src_ip, dst_ip, protocols, timestamp = parts

            # Determine which blocklist IP is involved and direction
            if src_ip in blocklist_ips:
                # Blocklist IP is source → inbound traffic
                ip = src_ip
                direction = "inbound"
            elif dst_ip in blocklist_ips:
                # Blocklist IP is destination → outbound traffic
                ip = dst_ip
                direction = "outbound"
            else:
                continue  # Should not happen

            key = (ip, direction)
            hits[key]["packet_count"] += 1

            # Parse protocols (colon-separated, e.g., "eth:ethertype:ip:tcp")
            # Extract meaningful protocols (skip eth, ethertype)
            protocol_list = protocols.split(':')
            # Filter out low-level protocols
            meaningful_protocols = [p for p in protocol_list if p not in ['eth', 'ethertype']]
            hits[key]["protocols"].update(meaningful_protocols)

            # Store timestamp
            hits[key]["timestamps"].append(float(timestamp))

    # Format output
    blocklist_hits = []
    for (ip, direction), data in sorted(hits.items()):
        # Sort protocols alphabetically
        protocols_sorted = sorted(data["protocols"])

        # Get min/max timestamps and format as ISO 8601
        timestamps = sorted(data["timestamps"])
        first_seen = format_iso8601(timestamps[0])
        last_seen = format_iso8601(timestamps[-1])

        blocklist_hits.append({
            "ip": ip,
            "direction": direction,
            "packet_count": data["packet_count"],
            "protocols": protocols_sorted,
            "first_seen": first_seen,
            "last_seen": last_seen
        })

    total_packets = sum(hit["packet_count"] for hit in blocklist_hits)

    return {
        "blocklist_hits": blocklist_hits,
        "total_blocklist_packets": total_packets
    }


def aggregate_summary(temp_dir):
    """
    Aggregate summary statistics.

    Returns:
        - total_packets: Total packet count
        - capture_duration_seconds: Duration in seconds (rounded to 2 decimals)
        - unique_source_ips: Count of unique source IPs
        - unique_destination_ips: Count of unique destination IPs
        - protocols_observed: Alphabetically sorted list of protocols
    """
    # Parse all packets
    # Format: src_ip \t dst_ip \t protocols \t timestamp
    all_packets = load_lines(temp_dir / "all_packets.txt")

    source_ips = set()
    dest_ips = set()
    protocols = set()
    timestamps = []

    for line in all_packets:
        parts = line.split('\t')
        if len(parts) == 4:
            src_ip, dst_ip, protocol_str, timestamp = parts

            source_ips.add(src_ip)
            dest_ips.add(dst_ip)

            # Parse protocols
            protocol_list = protocol_str.split(':')
            meaningful_protocols = [p for p in protocol_list if p not in ['eth', 'ethertype']]
            protocols.update(meaningful_protocols)

            timestamps.append(float(timestamp))

    # Calculate duration
    if timestamps:
        timestamps_sorted = sorted(timestamps)
        duration = timestamps_sorted[-1] - timestamps_sorted[0]
        duration = round(duration, 2)
    else:
        duration = 0.0

    return {
        "total_packets": len(all_packets),
        "capture_duration_seconds": duration,
        "unique_source_ips": len(source_ips),
        "unique_destination_ips": len(dest_ips),
        "protocols_observed": sorted(protocols)
    }


def format_iso8601(epoch_timestamp):
    """Convert Unix epoch timestamp to ISO 8601 UTC format (YYYY-MM-DDTHH:MM:SSZ)."""
    dt = datetime.fromtimestamp(epoch_timestamp, tz=timezone.utc)
    # Format without microseconds
    return dt.strftime('%Y-%m-%dT%H:%M:%SZ')


def main():
    parser = argparse.ArgumentParser(description='Aggregate pcap analysis data')
    parser.add_argument('--temp-dir', required=True, help='Temporary directory with tshark outputs')
    parser.add_argument('--blocklist', required=True, help='Blocklist file path')
    parser.add_argument('--output', required=True, help='Output JSON file path')
    args = parser.parse_args()

    temp_dir = Path(args.temp_dir)

    print("  Aggregating DNS queries...")
    dns_data = aggregate_dns(temp_dir)

    print("  Aggregating HTTP traffic...")
    http_data = aggregate_http(temp_dir)

    print("  Aggregating TCP issues...")
    tcp_data = aggregate_tcp_issues(temp_dir)

    print("  Aggregating blocklist traffic...")
    blocklist_data = aggregate_blocklist(temp_dir, args.blocklist)

    print("  Aggregating summary statistics...")
    summary_data = aggregate_summary(temp_dir)

    # Combine all sections
    report = {
        "dns_queries": dns_data,
        "http_analysis": http_data,
        "tcp_issues": tcp_data,
        "threat_detection": blocklist_data,
        "summary": summary_data
    }

    # Write JSON output
    with open(args.output, 'w') as f:
        json.dump(report, f, indent=2)

    print(f"  [OK] Report written to {args.output}")
    print(f"  Total sections: 5")
    print(f"  DNS queries: {dns_data['total_count']}")
    print(f"  HTTP requests: {http_data['total_requests']}")
    print(f"  Blocklist hits: {blocklist_data['total_blocklist_packets']} packets")


if __name__ == '__main__':
    main()
