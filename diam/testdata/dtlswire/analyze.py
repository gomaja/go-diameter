#!/usr/bin/env python3
"""Check Diameter transport evidence from tshark JSON, without DTLS keys."""
import argparse
import json
import struct
import subprocess
import sys
from dataclasses import dataclass

SCENARIOS = ("go-full", "go-auth-fail", "go-restart",
             "go-client-openssl-server", "openssl-client-go-server")
SECURE, PLAIN, FIXED = 5868, 3868, 45868
DATA, INIT, INIT_ACK, ABORT, SHUTDOWN, COOKIE, COOKIE_ACK, AUTH = 0, 1, 2, 6, 7, 10, 11, 15
ALERT, HANDSHAKE, APP = 21, 22, 23
# One DTLS 1.2 record per user message (RFC 6083 §§3.2, 4.1). The pinned GCM
# suite adds an 8-byte explicit nonce and a 16-byte tag to the 13-byte header.
OVERHEAD = 13 + 8 + 16
MAXIMUM = 16384


def check(ok, why):
    if not ok:
        raise ValueError(why)


def tlvs(data, parameters=False):
    """RFC 9260 §§3.2, 3.2.1. Final parameter padding may be outside the chunk."""
    while data:
        check(len(data) >= 4, "truncated TLV")
        kind, flags, size = struct.unpack_from("!BBH", data)
        check(4 <= size <= len(data), "bad TLV length")
        yield (kind << 8 | flags if parameters else kind), flags, data[4:size]
        padded = (size + 3) & ~3
        check(padded <= len(data) or (parameters and size == len(data)), "missing padding")
        data = data[padded:]


@dataclass(frozen=True)
class Chunk:
    time: float
    server: bool
    port: int
    client: int
    path: tuple
    kind: int
    flags: int
    body: bytes
    key: int


def chunks(rows):
    for row in rows:
        layer = row["_source"]["layers"]
        stamp = float(layer["frame"]["frame.time_relative"])
        # Offsets survive Linux cooked v1/v2 and Ethernet. The dissector's
        # SCTP subtree can stop before the last bundled DATA payload.
        frame = bytes.fromhex(layer["frame_raw"][0])
        ip = frame[layer["ip_raw"][1]:]
        check(len(ip) >= 20 and ip[0] >> 4 == 4 and ip[9] == 132, "expected IPv4 SCTP")
        size = int.from_bytes(ip[2:4], "big")
        check(size <= len(ip) and not (int.from_bytes(ip[6:8], "big") & 0x3fff),
              "truncated or fragmented IP packet")
        packet = ip[(ip[0] & 15) * 4:size]
        check(len(packet) >= 16, "short SCTP packet")
        src, dst = struct.unpack_from("!HH", packet)
        server = src in (SECURE, PLAIN)
        port, client = (src, dst) if server else (dst, src)
        check(port in (SECURE, PLAIN), "unexpected SCTP port")
        path = (ip[12:16], ip[16:20])
        key = None
        for kind, flags, body in tlvs(packet[12:]):
            if kind == AUTH:
                # RFC 4895 §§4, 6. AUTH covers only subsequent chunks.
                check(len(body) == 36 and body[2:4] == b"\0\3", "expected SHA-256 AUTH")
                key = int.from_bytes(body[:2], "big")
            check(kind != 64, "unexpected I-DATA")
            yield Chunk(stamp, server, port, client, path, kind, flags, body, key)


def negotiation(flow, multi=False, restart_ack=False):
    init = [c for c in flow if c.kind in (INIT, INIT_ACK)]
    check([(c.kind, c.server) for c in init] == [(INIT, False), (INIT_ACK, True)],
          "missing or repeated INIT/INIT_ACK")
    check(init[0].path == init[1].path[::-1], "INIT_ACK path mismatch")
    for c in init:
        check(len(c.body) >= 16 and struct.unpack_from("!HH", c.body, 8) == (4, 4),
              "expected four streams")
        params = list(tlvs(c.body[16:], True))
        # RFC 4895 §§3.2–3.3 and RFC 6083 §4.5. On Linux accepted-socket
        # restarts (lksctp-tools #81), the kernel's restart INIT_ACK can omit
        # CHUNK_LIST/HMAC_ALGO; both sides still abort before any DTLS traffic.
        if not (restart_ack and c.kind == INIT_ACK):
            check(any(k == 0x8003 and {0, 192} <= set(v) for k, _, v in params),
                  "missing DATA/FORWARD_TSN in CHUNK_LIST")
            check(any(k == 0x8004 and len(v) % 2 == 0 and
                      (3,) in struct.iter_unpack("!H", v) for k, _, v in params),
                  "missing SHA-256 in HMAC_ALGO")
        if multi:
            check(len({v for k, _, v in params if k == 5 and len(v) == 4}) >= 2,
                  "missing multihoming")
    return init[0]


@dataclass(frozen=True)
class Message:
    server: bool
    key: int
    stream: int
    unordered: bool
    ppid: int
    fragmented: bool
    payload: bytes


def messages(flow):
    # RFC 9260 §§3.3.1, 6.9. Fragments have consecutive TSNs in one
    # direction, even for unordered user messages (which cannot use SSN).
    partial = {}
    seen = {}
    for c in flow:
        if c.kind != DATA:
            continue
        check(len(c.body) > 12, "empty DATA")
        tsn, stream, ssn, ppid = struct.unpack_from("!IHHI", c.body)
        ident = (c.server, tsn)
        meta = (c.server, c.key, stream, bool(c.flags & 4), ppid)
        fragment = (meta, ssn, c.flags, c.body[12:])
        if ident in seen:
            check(seen[ident] == fragment, "inconsistent retransmission")
            continue
        seen[ident] = fragment
        if c.flags & 2:
            check(c.server not in partial, "overlapping DATA")
            partial[c.server] = (tsn, meta, ssn, bytearray())
        check(c.server in partial, "missing beginning fragment")
        want, first, sequence, buf = partial[c.server]
        check((tsn, meta, ssn) == (want, first, sequence), "fragment gap or metadata change")
        buf.extend(c.body[12:])
        if c.flags & 1:
            del partial[c.server]
            yield Message(*meta, not bool(c.flags & 2), bytes(buf))
        else:
            partial[c.server] = ((tsn + 1) & 0xffffffff, meta, ssn, buf)
    check(not partial, "missing end fragment")


def records(flow, openssl=None):
    for m in messages(flow):
        b = m.payload
        check(len(b) >= 13 and b[0] in (20, ALERT, HANDSHAKE, APP) and
              b[1:3] in (b"\xfe\xff", b"\xfe\xfd") and
              int.from_bytes(b[11:13], "big") == len(b) - 13, "DTLS record boundary")
        check(len(b) <= MAXIMUM + OVERHEAD, "oversize DTLS record")
        check(m.key in (0, 1), "missing or unexpected AUTH key")
        # OpenSSL's SCTP BIO can clear sndinfo for non-application records.
        check(m.ppid == 47 or (m.server == openssl and b[0] != APP and m.ppid == 0),
              "wrong DTLS PPID")
        epoch = int.from_bytes(b[3:5], "big")
        check(epoch in (0, 1), "unexpected DTLS epoch")
        if b[0] != APP:
            check(m.stream == 0 and not m.unordered, "misrouted DTLS control record")
        if b[0] == APP or epoch == 1:
            check(epoch == 1 and b[1:3] == b"\xfe\xfd" and len(b) >= OVERHEAD,
                  "invalid protected record")
        if b[0] == APP:
            check(m.key == 1, "application data before rollover")
        yield m


def established(flow, scenario, initial=False):
    openssl = {"go-client-openssl-server": True, "openssl-client-go-server": False}.get(scenario)
    negotiation(flow, scenario == "go-full")
    cookies = [(c.server, c.kind) for c in flow if c.kind in (COOKIE, COOKIE_ACK)]
    check(cookies == [(False, COOKIE), (True, COOKIE_ACK)], "missing cookie handshake")
    msgs = list(records(flow, openssl))
    for server in (False, True):
        side = [m for m in msgs if m.server == server]
        check(side and side[0].key == 0 and side[0].payload[0] == HANDSHAKE,
              "missing key 0 handshake")
        keys = [m.key for m in side]
        check(1 in keys and keys == sorted(keys), "invalid AUTH rollover")
        # RFC 6083 §§4.7–4.8. The OpenSSL client can use the previous
        # key for Finished (openssl/openssl#28998). Application data must
        # still switch to key 1, independently in both directions.
        finished = [i for i, m in enumerate(side) if m.payload[0] == HANDSHAKE
                    and m.payload[3:5] == b"\0\1"]
        check(len(finished) == 1 and
              (side[finished[0]].key == 1 or (openssl is False and not server)),
              "missing Finished or invalid Finished key")
        check(not any(m.payload[0] == APP for m in side[:finished[0]]),
              "application before Finished")
        apps = [m for m in side if m.payload[0] == APP]
        sizes = [(m.stream, m.unordered, len(m.payload) - OVERHEAD) for m in apps]
        check(sizes and sizes[0][:2] == (0, False), "missing capabilities")
        if scenario == "go-restart":
            check(sizes[1:] == [(1, False, 512)], "missing restart credit exchange")
        else:
            expected = [(1, False, MAXIMUM), (2, True, 1024)]
            if scenario == "go-full":
                expected = [(1, False, MAXIMUM - 4), expected[0], (1, False, 512), expected[1]]
            check(len(sizes) >= 2 and sizes[1][:2] == (0, False) and sizes[2:] == expected,
                  f"unexpected application sequence {sizes}")
            check(any(m.fragmented and len(m.payload) == MAXIMUM + OVERHEAD for m in apps),
                  "maximum record not fragmented")
        if not initial:
            last = side[-1]
            check(last.payload[0] == ALERT and last.key == 1 and last.payload[3:5] == b"\0\1"
                  and len(last.payload) == OVERHEAD + 2,
                  f"missing protected shutdown alert (server={server}, type={last.payload[0]}, key={last.key}, len={len(last.payload)})")


def restart(flow):
    old = [c for c in flow if c.client == FIXED]
    fresh = [c for c in flow if c.client != FIXED]
    starts = [i for i, c in enumerate(old) if c.kind == INIT]
    check(len(starts) == 2, "expected same-port restart")
    before, after = old[:starts[1]], old[starts[1]:]
    established(before, "go-restart", initial=True)
    check(any(not c.server and c.kind == ABORT for c in before) and
          not any(c.server and c.kind == ABORT or c.kind == SHUTDOWN for c in before),
          "initial association was not retained")
    # RFC 9260 §5.2.4.1 (verified erratum 7387), RFC 6083 §4.2.
    again = negotiation(after, restart_ack=True)
    first = old[starts[0]]
    check(again.path == first.path and again.body[:4] != first.body[:4], "not a new INIT on same tuple")
    cookie = next((c for c in after if not c.server and c.kind == COOKIE), None)
    abort = next((c for c in after if c.kind == ABORT), None)
    check(cookie and abort and cookie.path == again.path
          and abort.path in (again.path, again.path[::-1])
          and 0 <= abort.time - cookie.time <= 1, "missing immediate ABORT after restart")
    check(not any(c.server and c.kind == DATA for c in after), "server sent DATA after restart")
    check(all(m.payload[0] == HANDSHAKE and m.key == 0 for m in records(after)),
          "alert or application on restarted association")
    check(fresh and fresh[0].time > abort.time and len({c.client for c in fresh}) == 1,
          "missing fresh client port")
    check(fresh[0].kind == INIT and fresh[0].body[:4] not in
          (first.body[:4], again.body[:4]), "reused initiation tag")
    established(fresh, "go-restart")


def analyze(rows, scenario):
    packets = list(chunks(rows))
    secure = [c for c in packets if c.port == SECURE]
    plain = [c for c in packets if c.port == PLAIN]
    check(scenario in SCENARIOS and secure, "unknown scenario or empty capture")
    check(bool(plain) == (scenario == "go-full"), "unexpected or missing plaintext association")
    if scenario == "go-restart":
        restart(secure)
        return
    check(len({c.client for c in secure}) == 1, "multiple secure associations")
    if scenario == "go-auth-fail":
        negotiation(secure)
        msgs = list(records(secure))
        check(all(m.payload[0] != APP for m in msgs), "application before rejection")
        check(all(any(m.server == side and m.key == 0 and m.payload[0] == HANDSHAKE
                      for m in msgs) for side in (False, True)), "missing handshake")
        check(any(not m.server and m.payload[0] == HANDSHAKE and m.payload[13:14] == b"\x0b"
                  and len(m.payload) > 28 for m in msgs), "no client certificate")
        check(any(m.payload[0] == ALERT for m in msgs) or
              any(c.kind in (ABORT, SHUTDOWN) for c in secure), "no rejection evidence")
        return
    established(secure, scenario)
    if plain:
        check(len({c.client for c in plain}) == 1, "multiple plaintext associations")
        got = []
        for m in messages(plain):
            b = m.payload
            check(m.ppid == 46 and len(b) >= 20 and b[0] == 1 and
                  int.from_bytes(b[1:4], "big") == len(b), "invalid plaintext PPID or frame")
            got.append((m.server, bool(b[4] & 128), int.from_bytes(b[5:8], "big")))
        check(got == [(False, True, 257), (True, False, 257), (False, True, 272),
                      (True, False, 272)], "plaintext capabilities/credit exchange")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", choices=SCENARIOS)
    parser.add_argument("capture")
    args = parser.parse_args()
    if args.capture == "-":
        output = sys.stdin.buffer.read()
    else:
        output = subprocess.check_output(["tshark", "-n", "-r", args.capture,
                                          "-T", "json", "-x", "-j", "frame"])
    analyze(json.loads(output), args.scenario)
    print("PASS", args.scenario, args.capture)
