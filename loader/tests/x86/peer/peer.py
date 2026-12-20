"""M6-04: the echo end of the m6_04 cases, TCP and UDP on 17007.

TCP: echoes what it reads until the client's EOF (its half close), then sends b"bye\n"
and closes, so the relay's half close is visible both ways.
UDP: echoes each datagram from 17007, then sends b"stranger" to the same address from
17008: a source the client never sent to, which the relay must not pass on.
M8-14: UDP 17009 echoes datagrams as the stand-in's second destination.

M6-13 (docs/12 §4.9 item 4): every TCP connection and every UDP datagram that reaches it
is logged to stdout, one line each (`peer <UTC time> tcp|udp <source ip> <port> [<len>]`),
so `docker logs --since` shows whether anything from a phone arrived while its gate was
shut. Only the source address and a length: no payload. (nginx logs its own requests.)
"""
import datetime
import socket
import sys
import threading

PORT = 17007
LOG = threading.Lock()


def log(kind, addr, extra=""):
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    with LOG:
        sys.stdout.write(f"peer {now} {kind} {addr[0]} {addr[1]}{(' ' + extra) if extra else ''}\n")
        sys.stdout.flush()


def tcp_client(conn):
    with conn:
        while True:
            data = conn.recv(65536)
            if not data:
                break
            conn.sendall(data)
        conn.sendall(b"bye\n")


def tcp():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT))
    s.listen(64)
    while True:
        conn, addr = s.accept()
        log("tcp", addr)
        threading.Thread(target=tcp_client, args=(conn,), daemon=True).start()


def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    other = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    other.bind(("0.0.0.0", PORT + 1))
    while True:
        data, addr = s.recvfrom(65536)
        log("udp", addr, str(len(data)))
        other.sendto(b"stranger", addr)
        s.sendto(data, addr)


def udp_second():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 17009))
    while True:
        data, addr = s.recvfrom(65536)
        log("udp", addr, str(len(data)))
        s.sendto(data, addr)


threading.Thread(target=tcp, daemon=True).start()
threading.Thread(target=udp_second, daemon=True).start()
udp()
