from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import ARP
from colorama import Fore, Style, init
from datetime import datetime
import argparse
import os

init(autoreset=True)

# -----------------------------
# Command Line Arguments
# -----------------------------
parser = argparse.ArgumentParser(description="Python Network Sniffer")

parser.add_argument("--tcp", action="store_true", help="Capture only TCP packets")
parser.add_argument("--udp", action="store_true", help="Capture only UDP packets")
parser.add_argument("--icmp", action="store_true", help="Capture only ICMP packets")
parser.add_argument("--arp", action="store_true", help="Capture only ARP packets")

args = parser.parse_args()

# -----------------------------
# Create Output Folder
# -----------------------------
os.makedirs("output", exist_ok=True)
LOG_FILE = "output/packets.txt"


def save_log(message):
    with open(LOG_FILE, "a") as file:
        file.write(message + "\n")


def process_packet(packet):

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    protocol = "OTHER"

    src_ip = "-"
    dst_ip = "-"

    src_port = "-"
    dst_port = "-"

    ttl = "-"
    flags = "-"

    # -----------------------------
    # ARP Packet
    # -----------------------------
    if packet.haslayer(ARP):

        if not args.arp and (args.tcp or args.udp or args.icmp):
            return

        protocol = "ARP"

        src_ip = packet[ARP].psrc
        dst_ip = packet[ARP].pdst

    # -----------------------------
    # IP Packet
    # -----------------------------
    elif packet.haslayer(IP):

        ip = packet[IP]

        src_ip = ip.src
        dst_ip = ip.dst
        ttl = ip.ttl

        if packet.haslayer(TCP):

            if args.udp or args.icmp or args.arp:
                return

            protocol = "TCP"

            tcp = packet[TCP]

            src_port = tcp.sport
            dst_port = tcp.dport
            flags = tcp.flags

        elif packet.haslayer(UDP):

            if args.tcp or args.icmp or args.arp:
                return

            protocol = "UDP"

            udp = packet[UDP]

            src_port = udp.sport
            dst_port = udp.dport

        elif packet.haslayer(ICMP):

            if args.tcp or args.udp or args.arp:
                return

            protocol = "ICMP"

        else:
            if args.tcp or args.udp or args.icmp or args.arp:
                return

    else:
        return

    packet_length = len(packet)

    output = f"""
{'='*60}
Time        : {timestamp}
Protocol    : {protocol}

Source IP   : {src_ip}
Destination : {dst_ip}

Source Port : {src_port}
Dest Port   : {dst_port}

TTL         : {ttl}
TCP Flags   : {flags}

Packet Size : {packet_length} bytes
{'='*60}
"""

    print(Fore.GREEN + output)

    log_entry = (
        f"{timestamp} | "
        f"{protocol} | "
        f"{src_ip}:{src_port} -> "
        f"{dst_ip}:{dst_port} | "
        f"TTL={ttl} | "
        f"Flags={flags} | "
        f"Length={packet_length}"
    )

    save_log(log_entry)


def main():

    print(Fore.CYAN + "=" * 60)
    print(Fore.CYAN + "      Python Network Sniffer Started")
    print(Fore.CYAN + "=" * 60)

    print(Fore.YELLOW + "Press Ctrl + C to stop.\n")

    sniff(
        prn=process_packet,
        store=False
    )


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(Fore.RED + "\nSniffer stopped.")