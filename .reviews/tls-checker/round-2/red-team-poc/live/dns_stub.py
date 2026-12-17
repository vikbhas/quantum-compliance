#!/usr/bin/env python3
"""Tiny authoritative DNS stub for the round-2 live red-team PoC (loopback only, UDP).

Answers A/AAAA for *.poc-attacker.eu from ZONE and NXDOMAIN for every other name, so the
production tlsworker (TLS_WORKER_DNS=127.0.0.1:<port>) never sends a query off this host.
Rebinding is NOT exercised live (its first answer would have to be a public address, i.e. a
third-party host); it is covered by the Go PoC with a recording dialer.
Usage: dns_stub.py <port> <querylog>
"""
import socket
import struct
import sys

ZONE = {
    "imds.poc-attacker.eu": [("A", "169.254.169.254")],
    "azure.poc-attacker.eu": [("A", "168.63.129.16")],
    "loop6.poc-attacker.eu": [("AAAA", "::1")],
    "siit.poc-attacker.eu": [("AAAA", "::ffff:0:a9fe:a9fe")],
    "mapped.poc-attacker.eu": [("AAAA", "::ffff:169.254.169.254")],
    "srv6.poc-attacker.eu": [("AAAA", "5f00::1")],
    "unalloc.poc-attacker.eu": [("AAAA", "4000::1")],
    "nat64.poc-attacker.eu": [("AAAA", "64:ff9b::a9fe:a9fe")],
    "nat64local.poc-attacker.eu": [("AAAA", "64:ff9b:1::a9fe:a9fe")],
    "sixto4.poc-attacker.eu": [("AAAA", "2002:a9fe:a9fe::1")],
    "teredo.poc-attacker.eu": [("AAAA", "2001:0:4136:e378:8000:63bf:56fe:5601")],
    "doc3fff.poc-attacker.eu": [("AAAA", "3fff::1")],
    "ula.poc-attacker.eu": [("AAAA", "fd00:ec2::254")],
    "mixed.poc-attacker.eu": [("A", "192.0.2.1"), ("AAAA", "::1")],
}
counts = {}


def name_of(q, i):
    labels = []
    while q[i] != 0:
        n = q[i]
        labels.append(q[i + 1 : i + 1 + n].decode("ascii", "replace").lower())
        i += 1 + n
    return ".".join(labels), i + 1


def answer(q):
    name, i = name_of(q, 12)
    qtype = struct.unpack("!H", q[i : i + 2])[0]
    qend = i + 4
    counts[(name, qtype)] = counts.get((name, qtype), 0) + 1
    recs = ZONE.get(name)
    rcode = 0 if recs is not None else 3
    out_recs = []
    for typ, addr in recs or []:
        if typ == "A" and qtype == 1:
            out_recs.append((1, socket.inet_pton(socket.AF_INET, addr)))
        if typ == "AAAA" and qtype == 28:
            out_recs.append((28, socket.inet_pton(socket.AF_INET6, addr)))
    hdr = q[:2] + struct.pack("!HHHHH", 0x8180 | rcode, 1, len(out_recs), 0, 0)
    body = q[12:qend]
    for typ, rdata in out_recs:
        body += b"\xc0\x0c" + struct.pack("!HHIH", typ, 1, 0, len(rdata)) + rdata
    return hdr + body, name, qtype


def main():
    port = int(sys.argv[1])
    logf = open(sys.argv[2], "a", buffering=1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))
    while True:
        q, peer = s.recvfrom(1500)
        try:
            resp, name, qtype = answer(q)
            logf.write(f"{name} {qtype}\n")
            s.sendto(resp, peer)
        except Exception as e:  # malformed query: ignore
            logf.write(f"ERR {e}\n")


if __name__ == "__main__":
    main()
