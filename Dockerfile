# Network Packet Capture Analysis - Terminal-Bench Task
# Ubuntu 22.04 with tshark, Python, and pre-generated pcap file

FROM ubuntu:22.04

# Prevent interactive prompts during package installation
ENV DEBIAN_FRONTEND=noninteractive

# Install system dependencies
RUN apt-get update && apt-get install -y \
    tshark \
    tcpdump \
    python3 \
    python3-pip \
    jq \
    && rm -rf /var/lib/apt/lists/*

# Install Python packages
RUN pip3 install --no-cache-dir scapy==2.5.0

# Create application directory
WORKDIR /tmp/build

# Copy pcap generator and blocklist
COPY data/generate_pcap.py /tmp/build/
COPY data/blocklist.txt /tmp/build/

# Generate pcap file at build time
RUN python3 generate_pcap.py && \
    mkdir -p /app && \
    mv /tmp/build/capture.pcap /app/capture.pcap && \
    mv /tmp/build/blocklist.txt /app/blocklist.txt && \
    rm -f /tmp/build/generate_pcap.py

# Copy solution scripts to /app
COPY solution.sh /app/
COPY aggregate.py /app/

# Copy expected output fixture into tests directory (read-only for agents via volume mount)
RUN mkdir -p /app/tests
COPY data/expected_output.json /app/tests/expected_output.json

# Make solution script executable
RUN chmod +x /app/solution.sh

# Set working directory
WORKDIR /app

# Verify pcap was generated successfully
RUN test -f /app/capture.pcap && \
    echo "PCAP file generated: $(ls -lh /app/capture.pcap)" && \
    tshark -r /app/capture.pcap -c 5

# Default command: open bash shell for agent interaction
CMD ["/bin/bash"]
