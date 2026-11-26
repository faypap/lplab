#!/usr/bin/env python3
# R9 UDP egress trigger: connect() a UDP socket, then send() one datagram.
# connect() on UDP sends nothing; the datagram leaves with send() (sendto syscall on arm64).
import socket
import sys


def main():
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} <ip> <port>", file=sys.stderr)
        return 2
    ip, port = sys.argv[1], int(sys.argv[2])
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((ip, port))
        n = s.send(b"lplab-r9-connected")
        print(f"OK connected UDP send to {ip}:{port} bytes={n}")
    except OSError as e:
        print(f"connected UDP send attempted, result: {e}")
    finally:
        s.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
