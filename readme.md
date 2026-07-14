# Python Network Sniffer

A Python-based network packet sniffer built using **Scapy** that captures and analyzes live network traffic in real time. The tool extracts packet-level information such as source and destination IP addresses, protocol type, ports, packet size, TTL, and TCP flags, while supporting protocol-based filtering and logging.

---

## Features

* Capture live network packets
* Detect and analyze:

  * TCP
  * UDP
  * ICMP
  * ARP
* Display:

  * Timestamp
  * Source & Destination IP
  * Source & Destination Ports
  * Packet Size
  * TTL (Time To Live)
  * TCP Flags
* Filter packets by protocol using command-line arguments
* Save captured packet information to a log file
* Colorized terminal output for better readability

---

## Technologies Used

* Python 3
* Scapy
* Colorama
* argparse
* datetime
* os

---

## Project Structure

```
Python-Network-Sniffer/
│
├── main.py
├── requirements.txt
├── README.md
│
└── output/
    └── packets.txt
```

---

## Installation

### 1. Clone the Repository

```bash
git clone https://github.com/your-username/Python-Network-Sniffer.git

cd Python-Network-Sniffer
```

### 2. Create a Virtual Environment

```bash
python -m venv venv
```

### 3. Activate the Virtual Environment

**Windows**

```bash
venv\Scripts\activate
```

**Linux / macOS**

```bash
source venv/bin/activate
```

### 4. Install Dependencies

```bash
pip install -r requirements.txt
```

---

## Requirements

```
scapy
colorama
```

or install manually:

```bash
pip install scapy colorama
```

---

## Windows Setup

Scapy requires **Npcap** to capture live network packets on Windows.

Download and install Npcap:

https://npcap.com/#download

During installation, enable:

* Install Npcap in WinPcap API-compatible Mode

After installation:

* Restart your computer.
* Run the terminal as **Administrator**.
* Execute the program.

---

## Usage

Capture all packets:

```bash
python main.py
```

Capture only TCP packets:

```bash
python main.py --tcp
```

Capture only UDP packets:

```bash
python main.py --udp
```

Capture only ICMP packets:

```bash
python main.py --icmp
```

Capture only ARP packets:

```bash
python main.py --arp
```

---

## Sample Output

```
============================================================
Time        : 2026-07-14 18:42:31

Protocol    : TCP

Source IP   : 192.168.1.12
Destination : 142.250.183.78

Source Port : 52431
Dest Port   : 443

TTL         : 128
TCP Flags   : PA

Packet Size : 74 bytes
============================================================
```

---

## Packet Log

All captured packets are automatically stored in:

```
output/packets.txt
```

Example:

```
2026-07-14 18:42:31 | TCP | 192.168.1.12:52431 -> 142.250.183.78:443 | TTL=128 | Flags=PA | Length=74
```

---

## Learning Outcomes

This project helped strengthen understanding of:

* Network packet analysis
* TCP/IP protocol suite
* Python packet manipulation with Scapy
* Packet parsing
* Network traffic monitoring
* Command-line argument handling
* File logging
* Real-time packet processing

---

## Future Improvements

* Save captured packets in PCAP format
* Interface selection support
* Reverse DNS lookup
* Real-time protocol statistics
* Streamlit or Flask web dashboard
* Basic intrusion detection (Port Scan, SYN Flood, ICMP Flood)
* Export logs to CSV or JSON
* Packet search and filtering

---

## Disclaimer

This project is intended **only for educational purposes**. Capture and analyze network traffic **only on networks you own or have explicit permission to monitor**. Unauthorized packet sniffing may violate privacy laws and organizational security policies.

---

## Author

**Satwik Mishra**

B.Tech CSE (Cybersecurity)

Python • Networking • Cybersecurity • SOC • Ethical Hacking
