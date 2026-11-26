#!/usr/bin/env python3
"""R10 trigger: open a TCP connection with TCP Fast Open (MSG_FASTOPEN).

The connect happens inside sendmsg, so it never calls security_socket_connect:
a connect-only egress allow-list should not see it, while a security_socket_sendmsg
policy should. Prints one machine-readable RESULT line and exits 0 (so the harness
tells "the path ran" apart from "the path was blocked") unless the socket could not
be created at all.

Usage: tfo_connect.py <ip> <port> [timeout_s]
RESULT fields: path, local_port, ok, eperm, detail
"""
import errno
import select
import socket
import sys


def main() -> int:
    ip, port = sys.argv[1], int(sys.argv[2])
    timeout = float(sys.argv[3]) if len(sys.argv) > 3 else 5.0
    local_port, ok, eperm, detail = 0, False, False, ""
    fastopen = getattr(socket, "MSG_FASTOPEN", 0x20000000)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setblocking(False)
    try:
        # One byte of payload: the fast-open SYN carries data. The connection is
        # initiated by this call, not by a prior connect(). On a non-blocking
        # socket the fast-open sendto returns EINPROGRESS before the handshake
        # completes; an Override policy instead fails it synchronously with EPERM.
        try:
            s.sendto(b"x", fastopen, (ip, port))
            in_progress = False
        except BlockingIOError:
            in_progress = True
        except OSError as e:
            if e.errno == errno.EINPROGRESS:
                in_progress = True
            else:
                raise
        try:
            local_port = s.getsockname()[1]
        except OSError:
            local_port = 0
        if in_progress:
            select.select([], [s], [s], timeout)
        so_err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        if so_err == 0:
            ok = True
            detail = "sent"
        elif so_err in (errno.EPERM, errno.EACCES):
            eperm = True
            detail = f"SO_ERROR={errno.errorcode.get(so_err, so_err)}"
        else:
            detail = f"SO_ERROR={errno.errorcode.get(so_err, so_err)}"
    except PermissionError as e:            # EPERM / EACCES raised synchronously
        eperm = True
        detail = f"{e.__class__.__name__}: {e}"
    except OSError as e:
        detail = f"{e.__class__.__name__}: {e}"
        if getattr(e, "errno", None) in (errno.EPERM, errno.EACCES):
            eperm = True
    finally:
        try:
            if local_port == 0:
                local_port = s.getsockname()[1]
        except OSError:
            pass
        s.close()
    print(f"RESULT path=tfo_connect local_port={local_port} ok={ok} eperm={eperm} detail={detail!r}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
