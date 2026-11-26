#!/usr/bin/env python3
# R7 allow-list target. Accepts TCP connections and logs one line per accepted
# connection (UTC time, peer ip:port), then closes it. This log is the
# server-side ground truth for "the allowed connection really succeeded",
# independent of what the client-side trigger reports.
# Usage: python3 target_server.py [port]   (default 8080)
import datetime
import socket
import sys

port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", port))
s.listen(128)
print(f"listening on 0.0.0.0:{port}", flush=True)
while True:
    c, (ip, p) = s.accept()
    now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")
    print(f"{now} ACCEPT {ip}:{p}", flush=True)
    c.close()
