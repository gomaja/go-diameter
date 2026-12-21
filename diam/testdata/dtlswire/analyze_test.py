"""Synthetic tshark JSON rows. No sockets, external tools or DTLS keys."""
import struct
import unittest

import analyze as wire


def tlv(kind, body):
    return struct.pack("!HH", kind, len(body) + 4) + body + bytes(-len(body) % 4)


def chunk(kind, body=b"", flags=0):
    return tlv(kind << 8 | flags, body)


def record(kind, size, epoch):
    body = bytes(size + (24 if epoch else 0))
    if kind == wire.HANDSHAKE and not epoch:
        body = b"\x0b" + body[1:]
    return struct.pack("!BHH", kind, 0xfefd, epoch) + bytes(6) + struct.pack("!H", len(body)) + body


class Trace:
    def __init__(self):
        self.rows = []
        self.tsn = 1
        self.client = wire.FIXED
        self.port = wire.SECURE
        self.time = 0

    def packet(self, server, payload):
        src, dst = (self.port, self.client) if server else (self.client, self.port)
        sctp = struct.pack("!HHII", src, dst, 1, 0) + payload
        ips = (1, 2) if server else (2, 1)
        ip = struct.pack("!BBHHHBBHII", 69, 0, len(sctp) + 20, 1, 0, 64, 132, 0, *ips)
        self.time += .01
        layers = {"frame": {"frame.time_relative": str(self.time)},
                  "ip_raw": [ip.hex(), 14], "frame_raw": [(bytes(14) + ip + sctp).hex()]}
        self.rows.append({"_source": {"layers": layers}})

    def init(self, tag=1, second=2, hmac=3, auth=b"\0\xc0"):
        for server in (False, True):
            params = tlv(5, bytes(4)) + tlv(5, bytes([0, 0, 0, second]))
            params += tlv(0x8003, auth) + tlv(0x8004, struct.pack("!HH", hmac, 1))
            self.packet(server, chunk(1 + server, struct.pack("!IIHHI", tag, 65535, 4, 4, 1) + params))
        self.packet(False, chunk(wire.COOKIE))
        self.packet(True, chunk(wire.COOKIE_ACK))

    def data(self, server, body, stream=0, key=1, ppid=47, split=False, unordered=False):
        parts = [body[:500], body[500:]] if split else [body]
        for i, part in enumerate(parts):
            auth = b"" if key is None else chunk(wire.AUTH, struct.pack("!HH", key, 3) + bytes(32))
            flags = (2 if not i else 0) | (1 if i == len(parts) - 1 else 0) | (4 if unordered else 0)
            meta = struct.pack("!IHHI", self.tsn, stream, 0, ppid)
            self.packet(server, auth + chunk(wire.DATA, meta + part, flags))
            self.tsn += 1

    def secure(self, name="go-full", *, initial=False, maximum=16384, split=True,
               unordered=True, ppid=47, key=1, close=True, **init):
        self.init(**init)
        for side in (False, True):
            self.data(side, record(wire.HANDSHAKE, 80, 0), key=0)
        if name == "go-auth-fail":
            self.packet(True, chunk(wire.ABORT))
            return
        for side in (False, True):
            self.data(side, record(wire.HANDSHAKE, 24, 1),
                      key=0 if not side and name == "openssl-client-go-server" else 1)
        sizes = [(0, 148)]
        if name == "go-restart":
            sizes.append((1, 512))
        else:
            sizes.append((0, 80))
            if name == "go-full":
                sizes.append((1, 16380))
            sizes.append((1, maximum))
            if name == "go-full":
                sizes.append((1, 512))
            sizes.append((2, 1024))
        for stream, size in sizes:
            for side in (False, True):
                self.data(side, record(wire.APP, size, 1), stream, key, ppid,
                          split and size >= 16380, unordered and stream == 2)
        if close and not initial:
            for side in (False, True):
                self.data(side, record(wire.ALERT, 2, 1))

    def plain(self, ppid=46):
        self.port = wire.PLAIN
        for cmd in (257, 272):
            for side in (False, True):
                header = struct.pack("!IIIII", 0x01000014, cmd | (0 if side else 1 << 31), 0, 1, 2)
                self.data(side, header, key=None, ppid=ppid)

    def restart(self, delay=0, alert=False, tag=2, fresh=True):
        self.secure("go-restart", initial=True)
        self.packet(False, chunk(wire.ABORT))
        self.init(tag)
        self.time += delay
        if alert:
            self.data(True, record(wire.ALERT, 2, 1))
        self.packet(True, chunk(wire.ABORT))
        if fresh:
            self.client += 1
            self.secure("go-restart", tag=3)


class Analysis(unittest.TestCase):
    def test_all_scenarios(self):
        for scenario in wire.SCENARIOS:
            with self.subTest(scenario=scenario):
                trace = Trace()
                if scenario == "go-restart":
                    trace.restart()
                else:
                    trace.secure(scenario)
                    if scenario == "go-full":
                        trace.plain()
                wire.analyze(trace.rows, scenario)

    def test_bad_evidence(self):
        for args, why in [
                ({"maximum": 16388}, "oversize"), ({"split": False}, "not fragmented"),
                ({"auth": b"\0"}, "CHUNK_LIST"), ({"second": 0}, "multihoming"),
                ({"hmac": 1}, "HMAC_ALGO"), ({"unordered": False}, "application sequence"),
                ({"ppid": 46}, "DTLS PPID"), ({"key": None}, "missing or unexpected AUTH"),
                ({"key": 0}, "before rollover"), ({"close": False}, "shutdown alert")]:
            with self.subTest(args=args):
                trace = Trace()
                trace.secure(**args)
                trace.plain()
                with self.assertRaisesRegex(ValueError, why):
                    wire.analyze(trace.rows, "go-full")

    def test_plain_ppid(self):
        trace = Trace()
        trace.secure()
        trace.plain(47)
        with self.assertRaisesRegex(ValueError, "plaintext PPID"):
            wire.analyze(trace.rows, "go-full")

    def test_rejection_with_application(self):
        trace = Trace()
        trace.secure("go-auth-fail")
        trace.data(False, record(wire.APP, 64, 1))
        with self.assertRaisesRegex(ValueError, "application before rejection"):
            wire.analyze(trace.rows, "go-auth-fail")

    def test_restart_negative(self):
        for args in ({"delay": 2}, {"alert": True}, {"tag": 1}, {"fresh": False}):
            with self.subTest(args=args):
                trace = Trace()
                trace.restart(**args)
                with self.assertRaises(ValueError):
                    wire.analyze(trace.rows, "go-restart")

    def test_fragment_integrity(self):
        trace = Trace()
        trace.data(False, record(wire.APP, 1024, 1), split=True)
        with self.assertRaisesRegex(ValueError, "missing end"):
            list(wire.records(wire.chunks(trace.rows[:1])))
        with self.assertRaisesRegex(ValueError, "missing beginning"):
            list(wire.records(wire.chunks(trace.rows[1:])))
        trace.data(False, record(wire.APP, 64, 1) + b"x")
        with self.assertRaisesRegex(ValueError, "record boundary"):
            list(wire.records(wire.chunks(trace.rows)))

    def test_finished_exception_is_client_only(self):
        trace = Trace()
        trace.secure("openssl-client-go-server")
        with self.assertRaisesRegex(ValueError, "Finished key"):
            wire.analyze(trace.rows, "go-client-openssl-server")

    def test_auth_must_precede_data_in_same_packet(self):
        trace = Trace()
        body = struct.pack("!IHHI", 1, 0, 0, 47) + record(wire.APP, 64, 1)
        trace.packet(False, chunk(wire.DATA, body, 3) +
                     chunk(wire.AUTH, struct.pack("!HH", 1, 3) + bytes(32)))
        with self.assertRaisesRegex(ValueError, "AUTH key"):
            list(wire.records(wire.chunks(trace.rows)))

    def test_interop_control_ppid_is_scoped(self):
        trace = Trace()
        trace.data(True, record(wire.HANDSHAKE, 64, 0), ppid=0, key=0)
        list(wire.records(wire.chunks(trace.rows), True))
        with self.assertRaisesRegex(ValueError, "DTLS PPID"):
            list(wire.records(wire.chunks(trace.rows)))
        trace.data(True, record(wire.APP, 64, 1), ppid=0)
        with self.assertRaisesRegex(ValueError, "DTLS PPID"):
            list(wire.records(wire.chunks(trace.rows), True))
