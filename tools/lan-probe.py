#!/usr/bin/env python3
"""AppOS M6-13 developer-side LAN evidence, using Python >= 3.8 only.

Only scan the single caller-supplied IP address: no subnet enumeration or DNS
resolution. Ordinary TCP connects and UDP multicast/datagrams need no sudo,
root privileges, raw sockets, or third-party packages. Run via tools/py.sh.
"""

import argparse
import datetime
import errno
import ipaddress
import json
import math
import os
import secrets
import selectors
import socket
import struct
import sys
import threading
import time


def positive_int(value):
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return number


def duration(value):
    number = float(value)
    if not math.isfinite(number) or number < 0:
        raise argparse.ArgumentTypeError("must be finite and nonnegative")
    return number


def positive_duration(value):
    number = duration(value)
    if number == 0:
        raise argparse.ArgumentTypeError("must be positive")
    return number


def port_number(value):
    number = int(value)
    if not 1 <= number <= 65535:
        raise argparse.ArgumentTypeError("port must be in 1..65535")
    return number


def source_port(value):
    if value == "0":
        return 0
    return port_number(value)


def port_set(value):
    ports = set()
    try:
        for part in value.split(","):
            bounds = part.split("-")
            if len(bounds) == 1:
                ports.add(port_number(bounds[0]))
            elif len(bounds) == 2:
                low, high = (port_number(item) for item in bounds)
                if low > high:
                    raise ValueError("reversed range")
                ports.update(range(low, high + 1))
            else:
                raise ValueError("invalid range")
    except (ValueError, argparse.ArgumentTypeError) as exc:
        raise argparse.ArgumentTypeError("invalid ports: {}".format(value)) from exc
    return sorted(ports)


def literal(value):
    if "/" in value:
        raise ValueError("CIDR targets are forbidden; supply one IP literal")
    address, separator, scope = value.partition("%")
    try:
        ip = ipaddress.ip_address(address)
    except ValueError as exc:
        raise ValueError("expected one IPv4/IPv6 literal (no hostnames)") from exc
    if separator and (ip.version != 6 or not scope or "%" in scope):
        raise ValueError("invalid IPv6 scope")
    return ip, scope


def interface_index(value):
    try:
        index = int(value) if value.isdecimal() else socket.if_nametoindex(value)
    except (AttributeError, OSError, ValueError) as exc:
        raise ValueError("cannot resolve interface: {}".format(value)) from exc
    if not 0 < index <= 0xFFFFFFFF:
        raise ValueError("interface index must be nonzero and fit uint32")
    return index


def target(value, iface=None):
    ip, scope = literal(value)
    effective = ip.ipv4_mapped if ip.version == 6 and ip.ipv4_mapped else ip
    if (effective.is_multicast or effective.is_unspecified or
            effective == ipaddress.ip_address("255.255.255.255")):
        raise ValueError("multicast, broadcast and unspecified targets are forbidden")
    scope_id = interface_index(scope) if scope else 0
    if ip.version == 6 and not scope_id and iface:
        scope_id = interface_index(iface)
    if ip.version == 6 and ip.is_link_local and not scope_id:
        raise ValueError("IPv6 link-local target needs %scope or --iface")
    return (socket.AF_INET if ip.version == 4 else socket.AF_INET6,
            str(ip), scope_id)


def sockaddr(destination, port):
    family, address, scope_id = destination
    return (address, port) if family == socket.AF_INET else (address, port, 0, scope_id)


def timestamp():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def error_name(code):
    return errno.errorcode.get(code, "ERRNO_{}".format(code))


def tcp_scan(host, ports, timeout, concurrency, iface=None, retries=0):
    """Connect scan; then up to `retries` passes over the ports that timed out, at an
    eighth of the concurrency and twice the timeout (a phone on Wi-Fi power save drops or
    delays some SYNs under load: a port that opened must not hide behind a timeout)."""
    result = _tcp_scan(host, ports, timeout, concurrency, iface)
    result["retry_passes"] = []
    for _ in range(retries):
        again = result.pop("_timed_out")
        if not again:
            result["_timed_out"] = again
            break
        second = _tcp_scan(host, again, timeout * 2, max(1, concurrency // 8), iface)
        result["retry_passes"].append({"ports": len(again), "open": second["open"],
                                       "refused": second["refused"], "timeout": second["timeout"]})
        result["open"] = sorted(set(result["open"]) | set(second["open"]))
        result["refused"] += second["refused"]
        result["timeout"] = second["timeout"]
        for name, count in second["errors"].items():
            result["errors"][name] = result["errors"].get(name, 0) + count
        result["_timed_out"] = second["_timed_out"]
        result["timeout_ports_sample"] = sorted(second["_timed_out"])[:50]
        result["reachable"] = result["timeout"] <= len(ports) / 2
    result.pop("_timed_out", None)
    return result


def _tcp_scan(host, ports, timeout, concurrency, iface=None):
    destination = target(host, iface)
    started, start = timestamp(), time.monotonic()
    result = {"tool": "lan-probe", "cmd": "tcp-scan", "host": host,
              "family": "inet" if destination[0] == socket.AF_INET else "inet6",
              "ports_scanned": len(ports), "open": [], "refused": 0,
              "timeout": 0, "errors": {}, "timeout_ports_sample": [],
              "started": started}
    timed_out = []

    def record(port, code):
        if code == 0:
            result["open"].append(port)
        elif code == errno.ECONNREFUSED:
            result["refused"] += 1
        elif code == errno.ETIMEDOUT:
            result["timeout"] += 1
            timed_out.append(port)
        else:
            name = error_name(code)
            result["errors"][name] = result["errors"].get(name, 0) + 1

    pending = {}
    remaining = iter(ports)
    exhausted = False
    in_progress = {errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY,
                   errno.EINTR}
    with selectors.DefaultSelector() as selector:
        try:
            while not exhausted or pending:
                while not exhausted and len(pending) < concurrency:
                    port = next(remaining, None)
                    if port is None:
                        exhausted = True
                        break
                    # Socket creation failures (e.g. sandbox denial) are runtime
                    # failures, rather than evidence about the remote host.
                    sock = socket.socket(destination[0], socket.SOCK_STREAM)
                    try:
                        sock.setblocking(False)
                        code = sock.connect_ex(sockaddr(destination, port))
                        if code in in_progress:
                            selector.register(sock, selectors.EVENT_WRITE)
                            pending[sock] = (port, time.monotonic() + timeout)
                        else:
                            record(port, code)
                    finally:
                        if sock not in pending:
                            sock.close()
                if not pending:
                    continue
                wait = max(0, min(deadline for _, deadline in pending.values()) -
                           time.monotonic())
                for key, _ in selector.select(wait):
                    sock = key.fileobj
                    port, _ = pending.pop(sock)
                    try:
                        record(port, sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR))
                    finally:
                        selector.unregister(sock)
                        sock.close()
                now = time.monotonic()
                for sock, (port, deadline) in list(pending.items()):
                    if deadline <= now:
                        record(port, errno.ETIMEDOUT)
                        selector.unregister(sock)
                        del pending[sock]
                        sock.close()
        finally:
            for sock in pending:
                sock.close()
    result["open"].sort()
    result["timeout_ports_sample"] = sorted(timed_out)[:50]
    result["_timed_out"] = sorted(timed_out)
    result["elapsed_s"] = round(time.monotonic() - start, 6)
    result["reachable"] = result["timeout"] <= len(ports) / 2
    return result


def interface_ipv4(iface):
    """Best effort SIOCGIFADDR on Linux/macOS; otherwise use INADDR_ANY."""
    if not iface:
        return "0.0.0.0"
    if iface in ("lo", "lo0"):
        return "127.0.0.1"
    try:
        import fcntl
        request = 0xC0206921 if sys.platform == "darwin" else 0x8915
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            data = fcntl.ioctl(sock.fileno(), request,
                               struct.pack("256s", os.fsencode(iface)[:15]))
        return socket.inet_ntoa(data[20:24])
    except (ImportError, OSError):
        return "0.0.0.0"


def dns_name(data, offset):
    labels, seen = [], set()
    following = None
    expanded = 0
    while True:
        if offset >= len(data) or offset in seen:
            raise ValueError("truncated or cyclic DNS name")
        seen.add(offset)
        length = data[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("truncated pointer")
            if following is None:
                following = offset + 2
            offset = ((length & 0x3F) << 8) | data[offset + 1]
            continue
        if length & 0xC0:
            raise ValueError("invalid label")
        offset += 1
        if length == 0:
            return ".".join(labels), following if following is not None else offset
        if offset + length > len(data):
            raise ValueError("truncated label")
        expanded += length + 1
        if expanded > 254:
            raise ValueError("DNS name too long")
        labels.append(data[offset:offset + length].decode("utf-8", "backslashreplace"))
        offset += length


def parse_dns(data):
    record = {"response": bool(len(data) >= 4 and data[2] & 0x80),
              "answer": 0, "authority": 0, "additional": 0, "names": []}
    try:
        _, flags, questions, answers, authorities, additional = struct.unpack_from(
            "!6H", data)
        record.update(response=bool(flags & 0x8000), answer=answers,
                      authority=authorities, additional=additional)
        offset = 12
        for _ in range(questions):
            _, offset = dns_name(data, offset)
            if offset + 4 > len(data):
                raise ValueError("truncated question")
            offset += 4
        for section, count in (("answer", answers), ("authority", authorities),
                               ("additional", additional)):
            for _ in range(count):
                name, offset = dns_name(data, offset)
                _, _, _, size = struct.unpack_from("!HHIH", data, offset)
                offset += 10
                if offset + size > len(data):
                    raise ValueError("truncated record")
                offset += size
                if section != "authority" and name not in record["names"]:
                    record["names"].append(name)
    except (ValueError, struct.error):
        record["parse_error"] = True
    return record


def mdns_listen(seconds, group4="224.0.0.251", group6="ff02::fb", port=5353,
                iface=None, from_addresses=(), no_v4=False, no_v6=False, ready=None):
    started, start = timestamp(), time.monotonic()
    result = {"tool": "lan-probe", "cmd": "mdns-listen", "seconds": seconds,
              "groups": [], "join_errors": [], "total_packets": 0,
              "sources": {}, "other_sources": 0, "other_packets": 0,
              "matched_from": {}, "packets_from_matched": [],
              "started": started}
    # Other hosts on the LAN are counted, never named: only the --from addresses are kept.
    others = set()
    matches = {}
    for address in from_addresses:
        key = str(literal(address)[0])
        if address not in matches.setdefault(key, []):
            matches[key].append(address)
        result["matched_from"][address] = {"packets": 0, "responses": 0, "names": []}
    sockets = []
    with selectors.DefaultSelector() as selector:
        try:
            for family, group, disabled in ((socket.AF_INET, group4, no_v4),
                                             (socket.AF_INET6, group6, no_v6)):
                if disabled:
                    continue
                sock = None
                try:
                    sock = socket.socket(family, socket.SOCK_DGRAM)
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    if hasattr(socket, "SO_REUSEPORT"):
                        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                    if family == socket.AF_INET:
                        sock.bind(("", port))
                        membership = (socket.inet_aton(group) +
                                      socket.inet_aton(interface_ipv4(iface)))
                        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                                        membership)
                    else:
                        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                        sock.bind(("::", port))
                        index = interface_index(iface) if iface else 0
                        membership = socket.inet_pton(family, group) + struct.pack("=I", index)
                        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP,
                                        membership)
                    sock.setblocking(False)
                    selector.register(sock, selectors.EVENT_READ)
                    sockets.append(sock)
                    result["groups"].append(group)
                except (OSError, ValueError) as exc:
                    if sock is not None:
                        sock.close()
                    result["join_errors"].append({"group": group, "error": str(exc),
                                                  "errno": getattr(exc, "errno", None)})
            # Start the observation interval after membership setup; the callback
            # lets selftest send only after the listeners are ready.
            start = time.monotonic()
            if ready is not None:
                ready(result)
            deadline = start + seconds
            while sockets and time.monotonic() < deadline:
                for key, _ in selector.select(max(0, deadline - time.monotonic())):
                    try:
                        data, address = key.fileobj.recvfrom(65535)
                    except BlockingIOError:
                        continue
                    src = address[0]
                    if len(address) == 4 and address[3] and "%" not in src:
                        src += "%{}".format(address[3])
                    src_noscope = str(literal(src)[0])
                    response = bool(len(data) >= 4 and data[2] & 0x80)
                    result["total_packets"] += 1
                    matched = matches.get(src_noscope, ())
                    if not matched:
                        others.add(src_noscope)
                        result["other_sources"] = len(others)
                        result["other_packets"] += 1
                        continue
                    counts = result["sources"].setdefault(src, {"packets": 0, "responses": 0})
                    counts["packets"] += 1
                    counts["responses"] += int(response)
                    detail = {"t_s": round(time.monotonic() - start, 6),
                              "src": src, "src_noscope": src_noscope, "length": len(data)}
                    detail.update(parse_dns(data))
                    for requested in matched:
                        counts = result["matched_from"][requested]
                        counts["packets"] += 1
                        counts["responses"] += int(response)
                        for name in detail["names"]:
                            if name not in counts["names"] and len(counts["names"]) < 20:
                                counts["names"].append(name)
                    if len(result["packets_from_matched"]) < 200:
                        result["packets_from_matched"].append(detail)
        finally:
            for sock in sockets:
                sock.close()
    result["elapsed_s"] = round(time.monotonic() - start, 6)
    return result


def udp_send(host, port, count=5, interval=0.2, payload_text="appos-m6-13-probe",
             iface=None, source_port=0, listen_reply=0):
    destination = target(host, iface)
    nonce = secrets.token_hex(4)
    result = {"tool": "lan-probe", "cmd": "udp-send", "host": host,
              "port": port, "nonce": nonce, "sent": [], "replies": []}
    with socket.socket(destination[0], socket.SOCK_DGRAM) as sock:
        sock.bind(("", source_port) if destination[0] == socket.AF_INET else
                  ("::", source_port))
        for number in range(1, count + 1):
            payload = (payload_text + " #{} {}".format(number, nonce)).encode("utf-8")
            record = {"seq": number}
            try:
                record["bytes"] = sock.sendto(payload, sockaddr(destination, port))
            except OSError as exc:
                record["error"] = error_name(exc.errno)
            result["sent"].append(record)
            if number < count:
                time.sleep(interval)
        local = sock.getsockname()
        result["local"] = ("{}:{}" if destination[0] == socket.AF_INET else
                           "[{}]:{}").format(local[0], local[1])
        deadline = time.monotonic() + listen_reply
        while time.monotonic() < deadline:
            sock.settimeout(max(0.000001, deadline - time.monotonic()))
            try:
                data, address = sock.recvfrom(65535)
            except socket.timeout:
                break
            result["replies"].append({"src": address[0], "port": address[1],
                                      "length": len(data),
                                      "nonce_present": nonce.encode("ascii") in data})
    return result


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def selftest():
    failures = 0
    unavailable = {errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT,
                   errno.EADDRNOTAVAIL, errno.ENODEV, errno.ENETUNREACH}

    def report(name, action):
        nonlocal failures
        try:
            skipped = action()
            if skipped is not None:
                print("selftest {}: skip {}".format(name, skipped))
            else:
                print("selftest {}: ok".format(name))
        except Exception as exc:
            failures += 1
            print("selftest {}: FAIL {}: {}".format(name, type(exc).__name__, exc))

    def tcp_check(family, host):
        try:
            listener = socket.socket(family, socket.SOCK_STREAM)
            try:
                listener.bind((host, 0))
                listener.listen(8)
            except Exception:
                listener.close()
                raise
        except OSError as exc:
            if family == socket.AF_INET6 and exc.errno in unavailable:
                return "IPv6 loopback unavailable: {}".format(exc)
            raise
        with listener:
            port = listener.getsockname()[1]
            ports = list(range(max(1, port - 20), min(65535, port + 20) + 1))
            result = tcp_scan(host, ports, 1.0, 16)
            # Another program of this computer may listen near the port: tolerated, not timeouts.
            require(port in result["open"], "the listener was not found open: {}".format(result))
            require(result["refused"] + len(result["open"]) == len(ports),
                    "every other port must be refused or open: {}".format(result))
            # A bound, non-listening socket reserves a definitely closed port. Linux answers
            # its SYN with a reset; macOS drops it on loopback (a timeout): never open.
            with socket.socket(family, socket.SOCK_STREAM) as closed:
                closed.bind((host, 0))
                result = tcp_scan(host, [closed.getsockname()[1]], 1.0, 1)
                require(result["open"] == [] and result["refused"] + result["timeout"] == 1,
                        "reserved port must not be open: {}".format(result))

    def multicast_check():
        names = [name for _, name in socket.if_nameindex()]
        iface = next((name for name in ("lo0", "lo") if name in names), None)
        require(iface is not None, "no loopback multicast interface (lo0/lo)")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        require(port != 5353 and port >= 1024, "selftest needs a high non-mDNS port")
        # Labels are encoded from the actual text to avoid accidental malformed
        # test fixtures when the name changes.
        name = b"".join(bytes([len(label)]) + label
                        for label in b"appos-selftest.local".split(b".")) + b"\x00"
        packet = (struct.pack("!6H", 0, 0x8400, 0, 1, 0, 0) + name +
                  struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("127.0.0.1"))
        sent6 = []

        def send(joined):
            require("239.255.77.77" in joined["groups"],
                    "IPv4 multicast join failed: {}".format(joined["join_errors"]))
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
                sender.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                                  socket.inet_aton("127.0.0.1"))
                sender.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 0)
                sender.bind(("127.0.0.1", 0))
                sender.sendto(packet, ("239.255.77.77", port))
            if "ff02::77" not in joined["groups"]:
                require(all(item["errno"] in unavailable for item in joined["join_errors"]
                            if item["group"] == "ff02::77"),
                        "IPv6 multicast setup failed: {}".format(joined["join_errors"]))
                print("selftest mdns-ipv6: skip loopback group unavailable: {}".format(
                    joined["join_errors"]))
                return
            try:
                with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sender:
                    index = interface_index(iface)
                    sender.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 1)
                    sender.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
                    sender.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 0)
                    sender.bind(("::1", 0))
                    sender.sendto(packet, ("ff02::77", port, 0, index))
                    sent6.append(True)
            except OSError as exc:
                if exc.errno not in unavailable:
                    raise
                print("selftest mdns-ipv6: skip loopback multicast unavailable: {}".format(exc))

        result = mdns_listen(3, "239.255.77.77", "ff02::77", port, iface,
                             ("127.0.0.1", "::1"), ready=send)
        for address in (["127.0.0.1", "::1"] if sent6 else ["127.0.0.1"]):
            matched = result["matched_from"][address]
            require(matched["responses"] == 1, "expected one response: {}".format(result))
            require("appos-selftest.local" in matched["names"], "missing parsed RR name")
            require(any(p["src_noscope"] == address and p["response"] and
                        "appos-selftest.local" in p["names"] and not p.get("parse_error")
                        for p in result["packets_from_matched"]), "invalid DNS detail")

    def udp_check():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as echo:
            echo.bind(("127.0.0.1", 0))
            echo.settimeout(0.1)
            stop = threading.Event()
            errors = []

            def serve():
                try:
                    while not stop.is_set():
                        try:
                            data, address = echo.recvfrom(65535)
                        except socket.timeout:
                            continue
                        echo.sendto(data, address)
                except Exception as exc:
                    errors.append(exc)

            worker = threading.Thread(target=serve, daemon=True)
            worker.start()
            try:
                result = udp_send("127.0.0.1", echo.getsockname()[1], 3, 0.01,
                                  listen_reply=1)
            finally:
                stop.set()
                worker.join(2)
            require(not worker.is_alive() and not errors, "UDP echo worker failed")
            require(len(result["sent"]) == 3 and
                    all(item.get("bytes", 0) > 0 for item in result["sent"]), "send failed")
            require(len(result["replies"]) == 3, "expected three echo replies")
            require(all(item["nonce_present"] for item in result["replies"]),
                    "nonce missing from echo replies")

    def reject_check():
        for host in ("192.168.31.0/24", "224.0.0.251", "255.255.255.255"):
            # Exercise the same validation-to-exit-code path as the CLI,
            # without creating a subprocess or an output file.
            require(main(["tcp-scan", "--host", host, "--out", "unused"],
                         quiet_usage=True) == 2, "target was not rejected: " + host)

    report("tcp-ipv4", lambda: tcp_check(socket.AF_INET, "127.0.0.1"))
    report("tcp-ipv6", lambda: tcp_check(socket.AF_INET6, "::1"))
    report("mdns-loopback", multicast_check)
    report("udp-echo", udp_check)
    report("reject-targets", reject_check)
    return 1 if failures else 0


def parser_for_cli():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="cmd", required=True)
    tcp = commands.add_parser("tcp-scan", help="connect scan of one explicit IP")
    tcp.add_argument("--host", required=True)
    tcp.add_argument("--ports", type=port_set, default=port_set("1-65535"))
    tcp.add_argument("--timeout", type=positive_duration, default=1.0)
    tcp.add_argument("--concurrency", type=positive_int, default=512)
    tcp.add_argument("--iface")
    tcp.add_argument("--retries", type=int, default=0,
                     help="passes over timed-out ports (concurrency/8, timeout*2)")
    tcp.add_argument("--out", required=True)
    expect = tcp.add_mutually_exclusive_group()
    expect.add_argument("--expect-open", type=port_set,
                        help="require exactly this set of open ports")
    expect.add_argument("--expect-none-open", action="store_true")
    mdns = commands.add_parser("mdns-listen", help="passively record multicast evidence")
    mdns.add_argument("--seconds", type=positive_duration, default=300)
    mdns.add_argument("--group4", default="224.0.0.251")
    mdns.add_argument("--group6", default="ff02::fb")
    mdns.add_argument("--port", type=port_number, default=5353)
    mdns.add_argument("--iface")
    mdns.add_argument("--from", dest="from_addresses", action="append", default=[])
    mdns.add_argument("--out", required=True)
    mdns.add_argument("--no-v4", action="store_true")
    mdns.add_argument("--no-v6", action="store_true")
    mdns.add_argument("--expect-silent", action="store_true")
    udp = commands.add_parser("udp-send", help="send UDP probes to one explicit IP")
    udp.add_argument("--host", required=True)
    udp.add_argument("--port", type=port_number, required=True)
    udp.add_argument("--count", type=positive_int, default=5)
    udp.add_argument("--interval", type=duration, default=0.2)
    udp.add_argument("--payload-text", default="appos-m6-13-probe")
    udp.add_argument("--iface")
    udp.add_argument("--source-port", type=source_port, default=0)
    udp.add_argument("--listen-reply", type=duration, default=0)
    udp.add_argument("--out", required=True)
    commands.add_parser("selftest", help="loopback-only assertions; no evidence files")
    return parser


def validate(args):
    if args.cmd in ("tcp-scan", "udp-send"):
        target(args.host, args.iface)
    elif args.cmd == "mdns-listen":
        if args.no_v4 and args.no_v6:
            raise ValueError("cannot disable both multicast families")
        for value, version in ((args.group4, 4), (args.group6, 6)):
            ip, scope = literal(value)
            if ip.version != version or not ip.is_multicast or scope:
                raise ValueError("group must be an unscoped IPv{} multicast literal".format(version))
        if args.iface:
            interface_index(args.iface)
        for address in args.from_addresses:
            literal(address)
        if args.expect_silent and not args.from_addresses:
            raise ValueError("--expect-silent requires at least one --from")


def main(argv=None, quiet_usage=False):
    parser = parser_for_cli()
    args = parser.parse_args(argv)
    try:
        validate(args)
    except ValueError as exc:
        if not quiet_usage:
            print("lan-probe: usage error: {}".format(exc), file=sys.stderr)
        return 2
    try:
        if args.cmd == "selftest":
            return selftest()
        reason = None
        if args.cmd == "tcp-scan":
            started = time.monotonic()
            result = tcp_scan(args.host, args.ports, args.timeout, args.concurrency, args.iface,
                              max(0, args.retries))
            result["elapsed_s"] = round(time.monotonic() - started, 6)
            summary = "lan-probe tcp-scan {}: scanned {}, open {}, refused {}, timeout {}".format(
                args.host, result["ports_scanned"], result["open"], result["refused"], result["timeout"])
            expected = [] if args.expect_none_open else args.expect_open
            if expected is not None and result["open"] != expected:
                reason = "expected open {}, got {}".format(expected, result["open"])
        elif args.cmd == "mdns-listen":
            result = mdns_listen(args.seconds, args.group4, args.group6, args.port,
                                 args.iface, args.from_addresses, args.no_v4, args.no_v6)
            summary = "lan-probe mdns-listen: packets {}, joined {}".format(
                result["total_packets"], result["groups"])
            if not result["groups"]:
                reason = "no multicast groups joined: {}".format(result["join_errors"])
            elif args.expect_silent and any(counts["responses"] for counts in
                                            result["matched_from"].values()):
                reason = "expected silence; a --from address sent a DNS response"
        else:
            result = udp_send(args.host, args.port, args.count, args.interval,
                              args.payload_text, args.iface, args.source_port, args.listen_reply)
            successful = sum("bytes" in item for item in result["sent"])
            summary = "lan-probe udp-send {}:{}: sent {}/{}, replies {}".format(
                args.host, args.port, successful, args.count, len(result["replies"]))
            if successful != args.count:
                reason = "one or more datagrams could not be sent"
        with open(args.out, "w", encoding="utf-8") as output:
            json.dump(result, output, ensure_ascii=True, indent=2, allow_nan=False)
            output.write("\n")
        print(summary + ("; FAIL: " + reason if reason else ""))
        if args.cmd == "tcp-scan" and not result["reachable"]:
            print("WARNING: more than 50% timed out; peer may be unreachable; conclusion invalid")
        return 1 if reason else 0
    except (OSError, ValueError, OverflowError, KeyboardInterrupt) as exc:
        print("lan-probe: runtime failure: {}: {}".format(type(exc).__name__, exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
