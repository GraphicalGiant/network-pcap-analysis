#!/bin/bash
set -e

# Network Packet Capture Analysis - Reference Solution
# This script extracts network intelligence from a pcap file using tshark
# and aggregates it into a structured JSON report using Python.

echo "==================================================================="
echo "Network Packet Capture Analysis - Reference Solution"
echo "==================================================================="
echo ""

# Configuration
PCAP_FILE="${PCAP_FILE:-/app/capture.pcap}"
BLOCKLIST_FILE="${BLOCKLIST_FILE:-/app/blocklist.txt}"
OUTPUT_FILE="${OUTPUT_FILE:-/app/network_audit.json}"
TEMP_DIR="/tmp/pcap_analysis_$$"

# Create temp directory
mkdir -p "$TEMP_DIR"

echo "[1/6] Extracting DNS queries..."
# Extract DNS query names (QR=0 means query, not response)
tshark -r "$PCAP_FILE" -Y "dns.qr == 0" -T fields -e dns.qry.name 2>/dev/null > "$TEMP_DIR/dns_queries.txt"
DNS_QUERY_COUNT=$(wc -l < "$TEMP_DIR/dns_queries.txt")
echo "  Found $DNS_QUERY_COUNT DNS queries"

echo "[2/6] Extracting HTTP traffic..."
# Extract HTTP requests (host and method)
tshark -r "$PCAP_FILE" -Y "http.request" -T fields -e http.host -e http.request.method 2>/dev/null > "$TEMP_DIR/http_requests.txt"
HTTP_REQUEST_COUNT=$(wc -l < "$TEMP_DIR/http_requests.txt")
echo "  Found $HTTP_REQUEST_COUNT HTTP requests"

# Extract HTTP response status codes
tshark -r "$PCAP_FILE" -Y "http.response" -T fields -e http.response.code 2>/dev/null > "$TEMP_DIR/http_responses.txt"
HTTP_RESPONSE_COUNT=$(wc -l < "$TEMP_DIR/http_responses.txt")
echo "  Found $HTTP_RESPONSE_COUNT HTTP responses"

echo "[3/6] Extracting TCP issues..."
# Count TCP RST packets
RST_COUNT=$(tshark -r "$PCAP_FILE" -Y "tcp.flags.reset == 1" 2>/dev/null | wc -l)
echo "$RST_COUNT" > "$TEMP_DIR/rst_count.txt"
echo "  Found $RST_COUNT TCP RST packets"

# Extract SYN packets (for failed handshake detection)
tshark -r "$PCAP_FILE" -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0" -T fields \
  -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport 2>/dev/null > "$TEMP_DIR/syns.txt"
SYN_COUNT=$(wc -l < "$TEMP_DIR/syns.txt")
echo "  Found $SYN_COUNT SYN packets"

# Extract SYN-ACK packets (for failed handshake detection)
tshark -r "$PCAP_FILE" -Y "tcp.flags.syn == 1 && tcp.flags.ack == 1" -T fields \
  -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport 2>/dev/null > "$TEMP_DIR/synacks.txt"
SYNACK_COUNT=$(wc -l < "$TEMP_DIR/synacks.txt")
echo "  Found $SYNACK_COUNT SYN-ACK packets"

# Count retransmissions
RETRANS_COUNT=$(tshark -r "$PCAP_FILE" -Y "tcp.analysis.retransmission" 2>/dev/null | wc -l)
echo "$RETRANS_COUNT" > "$TEMP_DIR/retrans_count.txt"
echo "  Found $RETRANS_COUNT TCP retransmissions"

echo "[4/6] Extracting blocklist traffic..."
# Build tshark filter from blocklist file (OR-ing all IPs)
BLOCKLIST_FILTER=""
while IFS= read -r ip; do
  # Skip empty lines
  if [ -n "$ip" ]; then
    if [ -z "$BLOCKLIST_FILTER" ]; then
      BLOCKLIST_FILTER="(ip.src == $ip || ip.dst == $ip)"
    else
      BLOCKLIST_FILTER="$BLOCKLIST_FILTER || (ip.src == $ip || ip.dst == $ip)"
    fi
  fi
done < "$BLOCKLIST_FILE"

# Extract blocklist traffic: src IP, dst IP, protocols, timestamp
tshark -r "$PCAP_FILE" -Y "$BLOCKLIST_FILTER" -T fields \
  -e ip.src -e ip.dst -e frame.protocols -e frame.time_epoch 2>/dev/null > "$TEMP_DIR/blocklist_traffic.txt"
BLOCKLIST_COUNT=$(wc -l < "$TEMP_DIR/blocklist_traffic.txt")
echo "  Found $BLOCKLIST_COUNT blocklist packets"

echo "[5/6] Extracting summary statistics..."
# Extract all packet information for summary
tshark -r "$PCAP_FILE" -T fields -e ip.src -e ip.dst -e frame.protocols -e frame.time_epoch 2>/dev/null > "$TEMP_DIR/all_packets.txt"
TOTAL_PACKETS=$(wc -l < "$TEMP_DIR/all_packets.txt")
echo "  Total packets: $TOTAL_PACKETS"

echo "[6/6] Aggregating data and generating JSON report..."
# Call Python aggregation script
python3 /app/aggregate.py \
  --temp-dir "$TEMP_DIR" \
  --blocklist "$BLOCKLIST_FILE" \
  --output "$OUTPUT_FILE"

# Cleanup temp directory
rm -rf "$TEMP_DIR"

echo ""
echo "==================================================================="
echo "Analysis complete!"
echo "Output: $OUTPUT_FILE"
echo "==================================================================="

# Validate JSON
if command -v jq &> /dev/null; then
  echo ""
  echo "Validating JSON output..."
  jq empty "$OUTPUT_FILE" && echo "[OK] JSON is valid"
fi
