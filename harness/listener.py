#!/usr/bin/env python3
# Tiny loopback TCP listener: accept and immediately close. Used as the target
# for the connect micro-benchmark so each connect() completes instantly.
import socket, sys
port = int(sys.argv[1])
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port)); srv.listen(128)
while True:
    c, _ = srv.accept(); c.close()
