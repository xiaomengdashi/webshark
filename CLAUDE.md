# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

WebShark is a PCAP (packet capture) file analysis tool with a Wireshark-like GUI, built with Python and PyQt6. It uses Scapy for packet parsing and provides a three-panel interface: packet list, hierarchical packet details, and field information view.

## Common Commands

**Run the main application:**
```bash
python main.py [pcap_file]
```

**Install dependencies:**
```bash
pip install -r requirements.txt
```

**Convert PCAP to text format:**
```bash
python tools/pcap_to_text_scapy.py -i input.pcap -o output.txt [-n packet_count]
```

**View Wireshark text output:**
```bash
python tools/wireshark_viewer.py [text_file]
```

## Architecture

### Entry Point
- **[main.py](main.py)**: Main GUI application using PyQt6. Contains `PcapViewer` class with three-panel layout (packet table, tree view, detail view).

### Core Modules

**[src/parsers.py](src/parsers.py)**: Protocol parsing and tree building logic (1649 lines)
- `ProtocolParser`: Static methods for extracting packet metadata (protocols, addresses, TCP flags, info summaries)
- `TreeBuilder`: Builds hierarchical tree structures for each protocol layer
  - Each protocol has dedicated methods: `add_ethernet_layer()`, `add_ip_layer()`, `add_tcp_layer()`, etc.
  - Application layer parsers: HTTP, TLS, DNS, SSH, FTP, SMTP, DHCP
  - Comprehensive SCTP chunk parsing with IANA PPID mappings

**[src/styles.py](src/styles.py)**: UI styling with Tailwind-inspired CSS
- `STYLESHEET`: Complete Qt stylesheet (buttons, tables, trees, hex dump view)
- `get_protocol_color()`: Returns QColor for protocol-based color coding

### Tools

**[tools/pcap_to_text_scapy.py](tools/pcap_to_text_scapy.py)**: Converts PCAP files to Wireshark-style text representation (uses PyQt5)

**[tools/wireshark_viewer.py](tools/wireshark_viewer.py)**: PyQt5-based viewer for displaying text output from Wireshark or the converter tool

## Key Implementation Details

### Packet Parsing Flow
1. Load PCAP using Scapy's `rdpcap()`
2. For each packet, `ProtocolParser` extracts: protocols, source/destination, summary info
3. `TreeBuilder` constructs hierarchical tree nodes for each protocol layer
4. UI displays packet in table, tree view shows layers, detail pane shows hex/field values

### Protocol Support
- **Link Layer**: Ethernet
- **Network Layer**: IPv4, IPv6, ARP
- **Transport Layer**: TCP (with flag visualization), UDP, SCTP (comprehensive chunk parsing), ICMP
- **Application Layer**: HTTP, TLS/SSL (handshake messages), DNS, SSH, FTP, SMTP, DHCP

### UI State Management
- Tree node expansion states are remembered per protocol in `self.tree_states` dict
- TCP flags displayed as 16-bit binary representation (e.g., "·······AP···")
- Protocol colors applied to table rows via `src.styles.get_protocol_color()`

### Note on PyQt Versions
- Main application uses **PyQt6**
- Tools use **PyQt5** (inconsistency in the codebase)

### Note on Packet Parsing
- Despite `pyshark` being in requirements.txt, the main app uses **Scapy directly**, not PyShark/TShark
