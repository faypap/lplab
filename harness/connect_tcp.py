#!/usr/bin/env python3
# Baseline egress trigger: open a TCP connection via the ordinary connect()
# syscall. A narrow (sys_connect) policy is expected to SEE/BLOCK this.
import socket, sys

def main():
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} <ip> <port>", file=sys.stderr); return 2
    ip, port = sys.argv[1], int(sys.argv[2])
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(5)
    try:
        s.connect((ip, port))          # <-- connect() syscall
    except OSError as e:
        print(f"connect() attempted, result: {e}")
    else:
        print(f"OK connect() to {ip}:{port} local={s.getsockname()[1]}")
    finally:
        s.close()
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
