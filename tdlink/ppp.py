"""Minimal PPP (RFC 1661/1662) acting as the "server" side of an ActiveSync link.

Implements async-HDLC framing, LCP and IPCP well enough to bring up an IPv4
link with a Windows CE device, then hands IP packets to the network stack.
"""

from __future__ import annotations

import logging
import socket
import struct
import threading
import time
from typing import Callable

log = logging.getLogger("tdlink.ppp")

PROTO_IP = 0x0021
PROTO_LCP = 0xC021
PROTO_IPCP = 0x8021

CONF_REQ, CONF_ACK, CONF_NAK, CONF_REJ = 1, 2, 3, 4
TERM_REQ, TERM_ACK, CODE_REJ, PROTO_REJ = 5, 6, 7, 8
ECHO_REQ, ECHO_REP = 9, 10


def _make_fcstab():
    tab = []
    for b in range(256):
        v = b
        for _ in range(8):
            v = (v >> 1) ^ 0x8408 if v & 1 else v >> 1
        tab.append(v)
    return tab


_FCSTAB = _make_fcstab()


def fcs16(data: bytes, fcs: int = 0xFFFF) -> int:
    for b in data:
        fcs = (fcs >> 8) ^ _FCSTAB[(fcs ^ b) & 0xFF]
    return fcs


def encode_frame(proto: int, info: bytes) -> bytes:
    body = b"\xff\x03" + struct.pack(">H", proto) + info
    body += struct.pack("<H", fcs16(body) ^ 0xFFFF)
    out = bytearray(b"\x7e")
    for b in body:
        if b < 0x20 or b in (0x7E, 0x7D):
            out += bytes((0x7D, b ^ 0x20))
        else:
            out.append(b)
    out.append(0x7E)
    return bytes(out)


class HdlcDecoder:
    MAX = 8192

    def __init__(self):
        self.buf = bytearray()
        self.esc = False

    def feed(self, data: bytes) -> list[bytes]:
        frames = []
        for b in data:
            if b == 0x7E:
                if len(self.buf) >= 4:
                    if fcs16(self.buf) == 0xF0B8:
                        frames.append(bytes(self.buf[:-2]))
                    else:
                        log.debug("dropping frame with bad FCS (%d bytes)", len(self.buf))
                self.buf = bytearray()
                self.esc = False
            elif b == 0x7D:
                self.esc = True
            else:
                if self.esc:
                    b ^= 0x20
                    self.esc = False
                if len(self.buf) < self.MAX:
                    self.buf.append(b)
        return frames


def parse_frame(frame: bytes) -> tuple[int, bytes]:
    if frame[:2] == b"\xff\x03":
        frame = frame[2:]
    if not frame:
        return 0, b""
    if frame[0] & 1:  # protocol-field compression
        return frame[0], frame[1:]
    if len(frame) < 2:
        return 0, b""
    return (frame[0] << 8) | frame[1], frame[2:]


def parse_opts(data: bytes) -> list[tuple[int, bytes]]:
    opts, i = [], 0
    while i + 2 <= len(data):
        t, ln = data[i], data[i + 1]
        if ln < 2 or i + ln > len(data):
            break
        opts.append((t, bytes(data[i + 2 : i + ln])))
        i += ln
    return opts


def build_opts(opts) -> bytes:
    return b"".join(bytes((t, len(v) + 2)) + v for t, v in opts)


class PPP:
    LCP_OK_OPTS = {1, 2, 5, 7, 8}  # MRU, ACCM, magic, PFC, ACFC

    def __init__(self, send_raw: Callable[[bytes], None], local_ip: str, peer_ip: str,
                 on_ip: Callable[[bytes], None]):
        self.send_raw = send_raw
        self.local_ip = socket.inet_aton(local_ip)
        self.peer_ip = socket.inet_aton(peer_ip)
        self.on_ip = on_ip
        self.lock = threading.RLock()
        self.up_event = threading.Event()
        self.down_event = threading.Event()
        self._ident = 0
        self._running = False
        self._reset()

    # -- state -------------------------------------------------------------
    def _reset(self):
        self.lcp_local_ok = self.lcp_peer_ok = False
        self.ipcp_local_ok = self.ipcp_peer_ok = False
        self.lcp_opts = [(2, b"\x00\x00\x00\x00")]  # ACCM: nothing needs escaping
        self.ipcp_opts = [(3, self.local_ip)]
        self.lcp_req_id = self.ipcp_req_id = None
        self.lcp_last = self.ipcp_last = 0.0
        self.lcp_tries = self.ipcp_tries = 0
        self.up_event.clear()

    @property
    def lcp_open(self):
        return self.lcp_local_ok and self.lcp_peer_ok

    def _next_id(self):
        self._ident = (self._ident + 1) & 0xFF
        return self._ident

    def _send_cp(self, proto, code, ident, data=b""):
        info = struct.pack(">BBH", code, ident, 4 + len(data)) + data
        self.send_raw(encode_frame(proto, info))

    def _send_lcp_req(self):
        self.lcp_req_id = self._next_id()
        self.lcp_last = time.time()
        self.lcp_tries += 1
        self._send_cp(PROTO_LCP, CONF_REQ, self.lcp_req_id, build_opts(self.lcp_opts))

    def _send_ipcp_req(self):
        self.ipcp_req_id = self._next_id()
        self.ipcp_last = time.time()
        self.ipcp_tries += 1
        self._send_cp(PROTO_IPCP, CONF_REQ, self.ipcp_req_id, build_opts(self.ipcp_opts))

    def _check_up(self):
        if self.lcp_open and self.ipcp_local_ok and self.ipcp_peer_ok and not self.up_event.is_set():
            log.info("PPP link up: local %s, device %s",
                     socket.inet_ntoa(self.local_ip), socket.inet_ntoa(self.peer_ip))
            self.up_event.set()

    # -- lifecycle ---------------------------------------------------------
    def start(self):
        self._running = True
        threading.Thread(target=self._timer, name="ppp-timer", daemon=True).start()

    def stop(self):
        self._running = False

    def terminate(self, wait: float = 1.0):
        with self.lock:
            if self.lcp_open:
                self._send_cp(PROTO_LCP, TERM_REQ, self._next_id(), b"bye")
        self.down_event.wait(wait)
        self._running = False

    def _timer(self):
        while self._running:
            with self.lock:
                now = time.time()
                if not self.lcp_local_ok:
                    if now - self.lcp_last > 1.0:
                        if self.lcp_tries and self.lcp_tries % 10 == 0:
                            log.warning("no LCP ack after %d requests", self.lcp_tries)
                        self._send_lcp_req()
                elif self.lcp_open and not self.ipcp_local_ok:
                    if now - self.ipcp_last > 1.0:
                        self._send_ipcp_req()
            time.sleep(0.1)

    # -- input -------------------------------------------------------------
    def handle_frame(self, frame: bytes):
        proto, info = parse_frame(frame)
        with self.lock:
            if proto == PROTO_LCP:
                self._lcp(info)
            elif proto == PROTO_IPCP:
                if self.lcp_open:
                    self._ipcp(info)
            elif proto == PROTO_IP:
                if self.up_event.is_set():
                    self.on_ip(info)
            elif proto and self.lcp_open:
                log.debug("rejecting protocol 0x%04x", proto)
                self._send_cp(PROTO_LCP, PROTO_REJ, self._next_id(), struct.pack(">H", proto) + info[:1000])

    @staticmethod
    def _cp_header(info):
        if len(info) < 4:
            return None
        code, ident, length = struct.unpack(">BBH", info[:4])
        return code, ident, info[4:length]

    def _lcp(self, info):
        hdr = self._cp_header(info)
        if not hdr:
            return
        code, ident, data = hdr
        if code == CONF_REQ:
            opts = parse_opts(data)
            rej = [o for o in opts if o[0] not in self.LCP_OK_OPTS]
            if rej:
                self._send_cp(PROTO_LCP, CONF_REJ, ident, build_opts(rej))
                return
            if self.lcp_open:
                log.info("device restarted LCP negotiation")
                self._reset()
                self.lcp_last = 0.0
            self._send_cp(PROTO_LCP, CONF_ACK, ident, data)
            self.lcp_peer_ok = True
            log.debug("acked device LCP options %s", opts)
        elif code == CONF_ACK and ident == self.lcp_req_id:
            self.lcp_local_ok = True
            log.debug("device acked our LCP request")
        elif code == CONF_NAK and ident == self.lcp_req_id:
            naks = dict(parse_opts(data))
            self.lcp_opts = [(t, naks.get(t, v)) for t, v in self.lcp_opts]
            self._send_lcp_req()
        elif code == CONF_REJ and ident == self.lcp_req_id:
            rejected = {t for t, _ in parse_opts(data)}
            self.lcp_opts = [(t, v) for t, v in self.lcp_opts if t not in rejected]
            self._send_lcp_req()
        elif code == TERM_REQ:
            self._send_cp(PROTO_LCP, TERM_ACK, ident, b"")
            log.info("device terminated the PPP link")
            self._reset()
            self.down_event.set()
        elif code == TERM_ACK:
            self._reset()
            self.down_event.set()
        elif code == ECHO_REQ and self.lcp_open:
            self._send_cp(PROTO_LCP, ECHO_REP, ident, b"\x00\x00\x00\x00" + data[4:])
        elif code in (CODE_REJ, PROTO_REJ):
            log.debug("device rejected code/protocol: %s", data[:4].hex())
        if self.lcp_open and not self.ipcp_local_ok and self.ipcp_req_id is None:
            self._send_ipcp_req()
        self._check_up()

    def _ipcp(self, info):
        hdr = self._cp_header(info)
        if not hdr:
            return
        code, ident, data = hdr
        if code == CONF_REQ:
            rej, nak = [], []
            for t, v in parse_opts(data):
                if t == 3:  # IP-Address
                    if v != self.peer_ip:
                        nak.append((3, self.peer_ip))
                elif t in (129, 131):  # primary/secondary DNS (like pppd ms-dns)
                    if v != self.local_ip:
                        nak.append((t, self.local_ip))
                else:
                    rej.append((t, v))
            if rej:
                self._send_cp(PROTO_IPCP, CONF_REJ, ident, build_opts(rej))
            elif nak:
                self._send_cp(PROTO_IPCP, CONF_NAK, ident, build_opts(nak))
            else:
                self._send_cp(PROTO_IPCP, CONF_ACK, ident, data)
                self.ipcp_peer_ok = True
        elif code == CONF_ACK and ident == self.ipcp_req_id:
            self.ipcp_local_ok = True
        elif code == CONF_NAK and ident == self.ipcp_req_id:
            for t, v in parse_opts(data):
                if t == 3 and len(v) == 4:
                    self.local_ip = v
            self.ipcp_opts = [(3, self.local_ip)]
            self._send_ipcp_req()
        elif code == CONF_REJ and ident == self.ipcp_req_id:
            rejected = {t for t, _ in parse_opts(data)}
            self.ipcp_opts = [(t, v) for t, v in self.ipcp_opts if t not in rejected]
            self._send_ipcp_req()
        elif code == TERM_REQ:
            self._send_cp(PROTO_IPCP, TERM_ACK, ident, b"")
            self.ipcp_local_ok = self.ipcp_peer_ok = False
            self.up_event.clear()
        self._check_up()

    # -- output ------------------------------------------------------------
    def send_ip(self, packet: bytes):
        self.send_raw(encode_frame(PROTO_IP, packet))
