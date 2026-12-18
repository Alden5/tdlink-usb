"""A tiny user-space IPv4 + TCP stack, enough to talk ActiveSync over PPP.

It runs entirely in this process, so no OS network configuration, admin rights
or pppd are needed on any platform.  It supports passive and active opens,
in-order delivery, retransmission and graceful close; it does not try to be a
general-purpose TCP.
"""

from __future__ import annotations

import collections
import logging
import random
import socket
import struct
import threading
import time
from typing import Callable

log = logging.getLogger("tdlink.net")

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10
MASK = 0xFFFFFFFF
OUR_MSS = 1400
RCV_WINDOW = 65535


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def seq_lt(a, b):
    return a != b and ((b - a) & MASK) < 0x80000000


def seq_le(a, b):
    return a == b or seq_lt(a, b)


class _Seg:
    __slots__ = ("seq", "flags", "data", "opts", "last", "tries")

    def __init__(self, seq, flags, data, opts):
        self.seq, self.flags, self.data, self.opts = seq, flags, data, opts
        self.last, self.tries = time.time(), 0

    @property
    def length(self):
        return len(self.data) + (1 if self.flags & SYN else 0) + (1 if self.flags & FIN else 0)


class TcpConn:
    def __init__(self, stack: "IPStack", lport, rip: bytes, rport):
        self.stack = stack
        self.lport, self.rip, self.rport = lport, rip, rport
        self.state = "CLOSED"
        self.iss = random.getrandbits(32)
        self.snd_una = self.snd_nxt = self.iss
        self.rcv_nxt = 0
        self.peer_wnd = 4096
        self.mss = 536
        self.rx = bytearray()
        self.tx = bytearray()
        self.unacked: list[_Seg] = []
        self.cond = threading.Condition(stack.lock)
        self.fin_rcvd = self.fin_sent = self.closing = self.reset = False
        self.rto = 1.0
        self._last_adv = RCV_WINDOW

    def __repr__(self):
        return f"<TcpConn :{self.lport} -> {socket.inet_ntoa(self.rip)}:{self.rport} {self.state}>"

    # -- helpers (lock held) ----------------------------------------------
    def _adv_wnd(self):
        return max(0, RCV_WINDOW - len(self.rx))

    def _emit(self, flags, seq, data=b"", opts=b""):
        self._last_adv = self._adv_wnd()
        self.stack._send_tcp(self, flags, seq, data, opts)

    def _queue(self, flags, data=b"", opts=b""):
        seg = _Seg(self.snd_nxt, flags, bytes(data), opts)
        self.snd_nxt = (self.snd_nxt + seg.length) & MASK
        self.unacked.append(seg)
        self._emit(flags, seg.seq, seg.data, opts)

    def _flush(self):
        if self.state not in ("ESTABLISHED", "CLOSE_WAIT"):
            return
        while self.tx:
            inflight = (self.snd_nxt - self.snd_una) & MASK
            allow = min(self.peer_wnd, 16 * self.mss) - inflight
            if allow <= 0:
                if self.peer_wnd == 0 and inflight == 0:
                    allow = 1  # zero-window probe
                else:
                    break
            n = min(self.mss, allow, len(self.tx))
            chunk = self.tx[:n]
            del self.tx[:n]
            self._queue(ACK | PSH, chunk)
        if self.closing and not self.tx and not self.fin_sent:
            self.fin_sent = True
            self._queue(ACK | FIN)

    def _on_ack(self, ack, wnd):
        if seq_lt(self.snd_una, ack) and seq_le(ack, self.snd_nxt):
            self.snd_una = ack
            keep = []
            for seg in self.unacked:
                end = (seg.seq + seg.length) & MASK
                if seq_le(end, ack):
                    continue
                if seq_lt(seg.seq, ack):
                    cut = (ack - seg.seq) & MASK
                    if seg.flags & SYN:
                        cut -= 1
                        seg.flags &= ~SYN
                    seg.data = seg.data[cut:]
                    seg.seq = ack
                keep.append(seg)
            self.unacked = keep
            self.rto = 1.0
        self.peer_wnd = wnd

    def _set_mss(self, opts: bytes):
        i = 0
        while i < len(opts):
            kind = opts[i]
            if kind == 0:
                break
            if kind == 1:
                i += 1
                continue
            if i + 1 >= len(opts):
                break
            ln = opts[i + 1]
            if kind == 2 and ln == 4:
                self.mss = min(OUR_MSS, struct.unpack("!H", opts[i + 2 : i + 4])[0])
            i += max(ln, 2)

    def _segment_in(self, flags, seq, ack, wnd, data, opts):
        if flags & RST:
            if self.state != "CLOSED":
                log.debug("%r reset by peer", self)
                self.reset = True
                self.state = "CLOSED"
                self.stack._forget(self)
                self.cond.notify_all()
            return
        if self.state == "SYN_SENT":
            if flags & SYN and flags & ACK and ack == self.snd_nxt:
                self.rcv_nxt = (seq + 1) & MASK
                self._set_mss(opts)
                self._on_ack(ack, wnd)
                self.state = "ESTABLISHED"
                self._emit(ACK, self.snd_nxt)
                self.cond.notify_all()
            return
        if flags & SYN:
            # Retransmitted SYN: our SYN-ACK/ACK was probably lost.
            if self.state == "SYN_RCVD":
                self._emit(SYN | ACK, self.iss, b"", struct.pack("!BBH", 2, 4, OUR_MSS))
            else:
                self._emit(ACK, self.snd_nxt)
            return
        if flags & ACK:
            self._on_ack(ack, wnd)
            if self.state == "SYN_RCVD" and seq_le((self.iss + 1) & MASK, self.snd_una):
                self.state = "ESTABLISHED"
                self.stack._accepted(self)
        need_ack = False
        if data:
            need_ack = True
            off = (self.rcv_nxt - seq) & MASK
            if off < 0x80000000 and off < len(data):
                self.rx += data[off:]
                self.rcv_nxt = (self.rcv_nxt + len(data) - off) & MASK
                self.cond.notify_all()
        if flags & FIN:
            need_ack = True
            if ((seq + len(data)) & MASK) == self.rcv_nxt and not self.fin_rcvd:
                self.rcv_nxt = (self.rcv_nxt + 1) & MASK
                self.fin_rcvd = True
                if self.state == "ESTABLISHED":
                    self.state = "CLOSE_WAIT"
                self.cond.notify_all()
        if need_ack:
            self._emit(ACK, self.snd_nxt)
        self._flush()
        if self.fin_rcvd and self.fin_sent and not self.unacked:
            self.state = "CLOSED"
            self.stack._forget(self)
            self.cond.notify_all()
        elif self.unacked or self.tx:
            self.cond.notify_all()

    def _tick(self, now):
        for seg in self.unacked:
            if now - seg.last > self.rto:
                seg.tries += 1
                if seg.tries > 12:
                    log.warning("%r: giving up after repeated retransmissions", self)
                    self.reset = True
                    self.state = "CLOSED"
                    self.stack._forget(self)
                    self.cond.notify_all()
                    return
                seg.last = now
                self._emit(seg.flags, seg.seq, seg.data, seg.opts)
                self.rto = min(self.rto * 2, 8.0)
                break
        self._flush()

    # -- public API ---------------------------------------------------------
    def send(self, data: bytes):
        with self.cond:
            if self.reset or self.state == "CLOSED" or self.closing:
                raise ConnectionError("connection closed")
            self.tx += data
            self._flush()


    def recv(self, n: int, timeout: float | None = 30.0) -> bytes:
        deadline = None if timeout is None else time.time() + timeout
        with self.cond:
            while not self.rx and not self.fin_rcvd and not self.reset:
                remaining = None if deadline is None else deadline - time.time()
                if remaining is not None and remaining <= 0:
                    raise TimeoutError("timed out waiting for data from device")
                self.cond.wait(remaining if remaining is None else min(remaining, 0.5))
            if not self.rx and self.reset:
                raise ConnectionResetError("connection reset by device")
            out = bytes(self.rx[:n])
            del self.rx[:n]
            if self._last_adv < 4 * self.mss and self._adv_wnd() >= 4 * self.mss and self.state != "CLOSED":
                self._emit(ACK, self.snd_nxt)  # window update
            return out

    def recv_exact(self, n: int, timeout: float | None = 30.0) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = self.recv(n - len(buf), timeout)
            if not chunk:
                raise ConnectionError(f"device closed the connection ({len(buf)}/{n} bytes read)")
            buf += chunk
        return bytes(buf)

    def close(self):
        with self.cond:
            if self.state in ("CLOSED",) or self.closing:
                return
            self.closing = True
            self._flush()


class IPStack:
    def __init__(self, send_ip: Callable[[bytes], None], local_ip: str, peer_ip: str):
        self.send_ip = send_ip
        self.local_ip = socket.inet_aton(local_ip)
        self.peer_ip = socket.inet_aton(peer_ip)
        self.lock = threading.RLock()
        self.accept_cond = threading.Condition(self.lock)
        self.conns: dict[tuple, TcpConn] = {}
        self.listeners: dict[int, collections.deque] = {}
        self._ip_id = random.getrandbits(16)
        self._running = True
        threading.Thread(target=self._timer, name="tcp-timer", daemon=True).start()

    def stop(self):
        self._running = False

    def abort_all(self):
        """The link is gone: wake every connection so pending reads fail now, not at their timeout."""
        with self.lock:
            conns = list(self.conns.values())
        for conn in conns:
            with conn.cond:
                conn.reset = True
                conn.cond.notify_all()

    # -- IP layer -------------------------------------------------------------
    def _send_ipv4(self, proto: int, dst: bytes, payload: bytes):
        self._ip_id = (self._ip_id + 1) & 0xFFFF
        hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), self._ip_id, 0x4000, 64, proto, 0,
                          self.local_ip, dst)
        hdr = hdr[:10] + struct.pack("!H", checksum(hdr)) + hdr[12:]
        self.send_ip(hdr + payload)

    def handle_ip(self, pkt: bytes):
        if len(pkt) < 20 or pkt[0] >> 4 != 4:
            return
        ihl = (pkt[0] & 0x0F) * 4
        total = struct.unpack("!H", pkt[2:4])[0]
        proto = pkt[9]
        src, dst = pkt[12:16], pkt[16:20]
        payload = pkt[ihl:total]
        with self.lock:
            if proto == 6:
                self._tcp_in(src, dst, payload)
            elif proto == 1 and payload[:1] == b"\x08":  # ICMP echo request
                reply = b"\x00\x00\x00\x00" + payload[4:]
                reply = reply[:2] + struct.pack("!H", checksum(reply)) + reply[4:]
                self._send_ipv4(1, src, reply)
            elif proto == 17 and len(payload) >= 4:
                sport, dport = struct.unpack("!HH", payload[:4])
                log.debug("ignoring UDP %d -> %d", sport, dport)

    # -- TCP -------------------------------------------------------------------
    def _send_tcp(self, conn: TcpConn, flags, seq, data=b"", opts=b""):
        if len(opts) % 4:
            opts += b"\x00" * (4 - len(opts) % 4)
        ack = conn.rcv_nxt if flags & ACK else 0
        hlen = 20 + len(opts)
        hdr = struct.pack("!HHIIHHHH", conn.lport, conn.rport, seq & MASK, ack & MASK,
                          ((hlen // 4) << 12) | flags, conn._adv_wnd(), 0, 0) + opts
        pseudo = self.local_ip + conn.rip + struct.pack("!BBH", 0, 6, hlen + len(data))
        cs = checksum(pseudo + hdr + data)
        hdr = hdr[:16] + struct.pack("!H", cs) + hdr[18:]
        self._send_ipv4(6, conn.rip, hdr + data)

    def _send_rst(self, src, sport, dport, seq, ack, flags, dlen):
        if flags & ACK:
            rflags, rseq, rack = RST, ack, 0
        else:
            rflags, rseq, rack = RST | ACK, 0, (seq + dlen + (1 if flags & SYN else 0) + (1 if flags & FIN else 0)) & MASK
        hdr = struct.pack("!HHIIHHHH", dport, sport, rseq, rack, (5 << 12) | rflags, 0, 0, 0)
        pseudo = self.local_ip + src + struct.pack("!BBH", 0, 6, 20)
        hdr = hdr[:16] + struct.pack("!H", checksum(pseudo + hdr)) + hdr[18:]
        self._send_ipv4(6, src, hdr)

    def _tcp_in(self, src, dst, seg):
        if len(seg) < 20:
            return
        sport, dport, seq, ack, off_flags, wnd, _cs, _urg = struct.unpack("!HHIIHHHH", seg[:20])
        off = (off_flags >> 12) * 4
        flags = off_flags & 0x3F
        opts, data = seg[20:off], seg[off:]
        key = (dport, src, sport)
        conn = self.conns.get(key)
        if conn is not None:
            conn._segment_in(flags, seq, ack, wnd, data, opts)
            return
        if flags & SYN and not flags & ACK and dport in self.listeners:
            conn = TcpConn(self, dport, src, sport)
            conn.state = "SYN_RCVD"
            conn.rcv_nxt = (seq + 1) & MASK
            conn.peer_wnd = wnd
            conn._set_mss(opts)
            self.conns[key] = conn
            conn._queue(SYN | ACK, b"", struct.pack("!BBH", 2, 4, OUR_MSS))
            log.debug("incoming connection %r", conn)
            return
        if not flags & RST:
            self._send_rst(src, sport, dport, seq, ack, flags, len(data))

    def _forget(self, conn):
        self.conns.pop((conn.lport, conn.rip, conn.rport), None)

    def _accepted(self, conn):
        q = self.listeners.get(conn.lport)
        if q is not None:
            q.append(conn)
            self.accept_cond.notify_all()

    def _timer(self):
        while self._running:
            with self.lock:
                now = time.time()
                for conn in list(self.conns.values()):
                    conn._tick(now)
            time.sleep(0.1)

    # -- public API -------------------------------------------------------------
    def listen(self, port: int):
        with self.lock:
            self.listeners.setdefault(port, collections.deque())

    def accept(self, ports, timeout: float = 30.0) -> TcpConn:
        if isinstance(ports, int):
            ports = [ports]
        deadline = time.time() + timeout
        with self.accept_cond:
            while True:
                for p in ports:
                    q = self.listeners.get(p)
                    if q:
                        return q.popleft()
                remaining = deadline - time.time()
                if remaining <= 0:
                    raise TimeoutError(f"no connection from device on port(s) {ports}")
                self.accept_cond.wait(min(remaining, 0.5))

    def connect(self, ip: str, port: int, timeout: float = 15.0) -> TcpConn:
        rip = socket.inet_aton(ip)
        with self.lock:
            lport = random.randint(49152, 65000)
            while (lport, rip, port) in self.conns:
                lport += 1
            conn = TcpConn(self, lport, rip, port)
            conn.state = "SYN_SENT"
            self.conns[(lport, rip, port)] = conn
            conn._queue(SYN, b"", struct.pack("!BBH", 2, 4, OUR_MSS))
            deadline = time.time() + timeout
            while conn.state == "SYN_SENT" and not conn.reset:
                remaining = deadline - time.time()
                if remaining <= 0:
                    self._forget(conn)
                    raise TimeoutError(f"device did not accept a connection on port {port}")
                conn.cond.wait(min(remaining, 0.5))
            if conn.reset:
                raise ConnectionRefusedError(f"device refused connection on port {port}")
            return conn
