"""usage: asks.py HOST PORT KIND DELAY: the first answer of a TLS 1.3 server to this client, over a line that takes DELAY ms there and back: the middle one of three, as
[ms, TCP segments with data, bytes, segments that are there after one and a half round trips]. certificates.py runs it."""
import json
import socket
import ssl
import struct
import sys
import threading
import time

host, port, kind, delay = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4]) / 1000
c = ssl.create_default_context()
c.check_hostname, c.verify_mode, c.minimum_version = False, ssl.CERT_NONE, ssl.TLSVersion.TLSv1_3
c.options |= 3 << 32  # SSL_OP_NO_TX_ and _RX_CERTIFICATE_COMPRESSION: what is counted is the certificate as it is
rows = []


def counted(s: socket.socket) -> tuple[int, int]:
    """tcpi_data_segs_in and tcpi_bytes_received of struct tcp_info (linux/tcp.h)."""
    info = s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 256)
    return struct.unpack_from("=I", info, 152)[0], struct.unpack_from("=Q", info, 128)[0]


for _ in range(3):
    s = socket.create_connection((host, port), timeout=20)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if kind == "postgres":
        s.sendall(struct.pack(">II", 8, 80877103))
        assert s.recv(1) == b"S"
    elif kind == "mysql":
        s.recv(4096)
        # protocol 4.1, TLS, secure connection, plugin names, long passwords
        s.sendall(struct.pack("<I", 32)[:3] + b"\x01" + struct.pack("<IIB23x", 0x00088A01, 1 << 24, 45))
    elif kind == "smtp":
        f = s.makefile("rb")
        for say in (b"", b"EHLO asks.lab.example\r\n", b"STARTTLS\r\n"):
            s.sendall(say)
            while (line := f.readline())[3:4] == b"-":
                pass
        assert line[:3] == b"220"
    look, was, early = s.dup(), counted(s), []
    clock, t = threading.Timer(1.5 * delay, lambda look=look, was=was, early=early: early.append(counted(look)[0] - was[0])), time.monotonic()
    clock.start()
    w = c.wrap_socket(s, server_hostname="lab.example")
    ms, now = 1000 * (time.monotonic() - t), counted(look)
    clock.join()
    rows.append((round(ms, 1), now[0] - was[0], now[1] - was[1], min(early[0], now[0] - was[0])))
    w.close()
    look.close()
print(json.dumps(sorted(rows)[1]))
