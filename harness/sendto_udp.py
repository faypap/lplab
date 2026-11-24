#!/usr/bin/env python3
# UDP egress trigger: send a datagram via sendto(). No connect() syscall and
# no tcp_connect path. Tests whether connect-anchored policies miss UDP egress.
import socket, sys

def main():
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} <ip> <port>", file=sys.stderr); return 2
    ip, port = sys.argv[1], int(sys.argv[2])
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.sendto(b"lplab-egress-marker", (ip, port))   # <-- sendto() syscall
        print(f"OK sendto() UDP {ip}:{port}")
    except OSError as e:
        print(f"sendto() attempted, result: {e}")
    finally:
        s.close()
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
