"""A mail server up to STARTTLS, in front of an `openssl s_server` that prints the handshake: relay.py LISTEN TO."""
import socket
import sys
import threading

listen, to = map(int, sys.argv[1:])


def pump(a: socket.socket, b: socket.socket) -> None:
    try:
        while data := a.recv(65536):
            b.sendall(data)
        b.shutdown(socket.SHUT_WR)
    except OSError:
        pass  # the sender goes away when it gets no mail server behind the handshake


with socket.create_server(("", listen)) as server:
    print("ready", flush=True)
    peer, _ = server.accept()
    peer.sendall(b"220 relay.lab.example ESMTP\r\n")
    lines = peer.makefile("rb", buffering=0)
    while line := lines.readline():
        if line.upper().startswith(b"STARTTLS"):
            break
        peer.sendall(b"250-relay.lab.example\r\n250 STARTTLS\r\n")
    peer.sendall(b"220 go ahead\r\n")
    inner = socket.create_connection(("127.0.0.1", to))
    back = threading.Thread(target=pump, args=(inner, peer))
    back.start()
    pump(peer, inner)
    back.join()
