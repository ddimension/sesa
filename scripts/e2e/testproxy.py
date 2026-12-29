#!/usr/bin/env python3
"""Tiny SOCKS5 and HTTP CONNECT proxy for the end-to-end test (ADR 0047). Dummy data only.

Usage: testproxy.py PORT LOG. Listens on 127.0.0.1:PORT, speaks both protocols (chosen by the
first byte), asks for the dummy credentials `proxyuser:proxy-dummy-pw` and appends one line per
connection (`protocol host:port`) to LOG.
"""

import base64
import socket
import sys
import threading

USER, PASSWORD = b"proxyuser", b"proxy-dummy-pw"


def read(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise EOFError
        data += chunk
    return data


def pipe(source, target):
    try:
        while chunk := source.recv(65536):
            target.sendall(chunk)
    except OSError:
        pass
    finally:
        try:
            target.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def socks5(client):
    methods = read(client, read(client, 1)[0])
    if 2 not in methods:
        client.sendall(b"\x05\xff")
        return None
    client.sendall(b"\x05\x02")
    read(client, 1)
    user = read(client, read(client, 1)[0])
    password = read(client, read(client, 1)[0])
    ok = (user, password) == (USER, PASSWORD)
    client.sendall(b"\x01" + (b"\x00" if ok else b"\x01"))
    if not ok:
        return None
    _, _, _, kind = read(client, 4)
    if kind == 1:
        host = socket.inet_ntop(socket.AF_INET, read(client, 4))
    elif kind == 4:
        host = socket.inet_ntop(socket.AF_INET6, read(client, 16))
    else:
        host = read(client, read(client, 1)[0]).decode()
    port = int.from_bytes(read(client, 2), "big")
    server = socket.create_connection((host, port), timeout=10)
    client.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
    return server, f"socks5 {host}:{port}"


def http(client, first):
    head = first
    while not head.endswith(b"\r\n\r\n"):
        head += read(client, 1)
    lines = head.decode().split("\r\n")
    method, target, _ = lines[0].split(" ", 2)
    want = "Proxy-Authorization: Basic " + base64.b64encode(USER + b":" + PASSWORD).decode()
    if method != "CONNECT" or want not in lines:
        client.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
        return None
    host, port = target.rsplit(":", 1)
    server = socket.create_connection((host.strip("[]"), int(port)), timeout=10)
    client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
    return server, f"http {target}"


def serve(client, log):
    with client:
        try:
            first = read(client, 1)
            result = socks5(client) if first == b"\x05" else http(client, first)
            if result is None:
                return
            server, line = result
            with server:
                server.settimeout(None)
                with open(log, "a", encoding="utf-8") as out:
                    out.write(line + "\n")
                thread = threading.Thread(target=pipe, args=(client, server), daemon=True)
                thread.start()
                pipe(server, client)
        except (OSError, EOFError, ValueError):
            pass


def main():
    port, log = int(sys.argv[1]), sys.argv[2]
    listener = socket.create_server(("127.0.0.1", port))
    while True:
        client, _ = listener.accept()
        threading.Thread(target=serve, args=(client, log), daemon=True).start()


if __name__ == "__main__":
    main()
