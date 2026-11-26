#!/usr/bin/env python3
"""R10 trigger: connect from an AF_INET6 socket to an IPv4-mapped address ::ffff:<ip>.

The socket family is AF_INET6 and the destination is the allowed/denied IPv4 address
in mapped form. Tests whether a Tetragon SAddr/NotSAddr filter written with a plain
IPv4 value matches a mapped v6 sockaddr. On the wire this is an ordinary IPv4 SYN.

Usage: connect_mapped.py <ip> <port> [timeout_s]
RESULT fields: path, local_port, ok, eperm, detail
"""
import socket
import sys


def main() -> int:
    ip, port = sys.argv[1], int(sys.argv[2])
    timeout = float(sys.argv[3]) if len(sys.argv) > 3 else 5.0
    local_port, ok, eperm, detail = 0, False, False, ""
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    # Allow v4-mapped destinations on this v6 socket.
    try:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    except OSError:
        pass
    s.settimeout(timeout)
    mapped = "::ffff:" + ip
    try:
        s.connect((mapped, port))
        local_port = s.getsockname()[1]
        ok = True
        detail = "connected"
    except PermissionError as e:
        eperm = True
        detail = f"{e.__class__.__name__}: {e}"
    except OSError as e:
        detail = f"{e.__class__.__name__}: {e}"
        if getattr(e, "errno", None) in (1, 13):
            eperm = True
        try:
            local_port = s.getsockname()[1]
        except OSError:
            local_port = 0
    finally:
        s.close()
    print(f"RESULT path=connect_mapped local_port={local_port} ok={ok} eperm={eperm} detail={detail!r}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
