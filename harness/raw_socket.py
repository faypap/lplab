#!/usr/bin/env python3
# Raw-socket egress trigger: craft a TCP SYN and send it via a raw IP socket
# (Scapy), bypassing the kernel TCP socket layer entirely. Needs CAP_NET_RAW
# (present by default in containers).
import sys
from scapy.all import IP, TCP, send

def main():
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} <ip> <port>", file=sys.stderr); return 2
    ip, port = sys.argv[1], int(sys.argv[2])
    pkt = IP(dst=ip) / TCP(dport=port, flags="S")
    try:
        send(pkt, verbose=0)          # raw IP socket: no connect(), no tcp_connect
        print(f"OK raw SYN to {ip}:{port}")
    except OSError as e:
        print(f"raw send attempted, result: {e}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
