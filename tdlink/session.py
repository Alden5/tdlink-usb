"""ActiveSync connection management (the "DCCM" handshake) over the user-space link.

Two generations of the protocol exist and both are handled:

* legacy (Windows CE <= 4.x and many embedded CE 5/6 builds): the device
  connects to the desktop on TCP 5679, sends an info packet and expects pings;
  RAPI sessions are opened by the desktop connecting to the device on TCP 990.
* WM5-style: the device connects to the desktop on TCP 990, runs a small
  request/response handshake, sends an info packet; RAPI sessions are opened
  by asking the device to connect back to 990 with a request id.

Wire formats follow the SynCE project's odccm/librapi2 implementation.
"""

from __future__ import annotations

import logging
import struct
import threading
import time
import uuid
from dataclasses import dataclass

from .netstack import IPStack, TcpConn
from .ppp import PPP, HdlcDecoder
from .rapi import Rapi
from .usblink import UsbLink

log = logging.getLogger("tdlink.session")

LOCAL_IP = "192.168.131.102"
DEVICE_IP = "192.168.131.201"
DCCM_PORT = 5679
RAPI_PORT = 990
DCCM_PING = 0x12345678

CPU_TYPES = {386: "x86", 486: "x86", 586: "x86 (Pentium)", 2577: "ARM (StrongARM/XScale)",
             2586: "ARM 720", 2588: "ARM 920", 2589: "ARM 7TDMI", 70001: "ARM", 4000: "MIPS R4000",
             10003: "SH3", 10004: "SH4"}


class PasswordRequired(RuntimeError):
    pass


@dataclass
class DeviceInfo:
    protocol: str
    name: str = ""
    platform: str = ""
    model: str = ""
    os_major: int = 0
    os_minor: int = 0
    build: int = 0
    cpu_type: int = 0
    partner_id: int = 0
    guid: str = ""
    password_key: int = 0

    @property
    def cpu_name(self):
        return CPU_TYPES.get(self.cpu_type, str(self.cpu_type))


def _u32(b: bytes) -> int:
    return struct.unpack("<I", b)[0]


def _wstr_at(buf: bytes, offset: int) -> str:
    if offset >= len(buf):
        return ""
    end = offset
    while end + 1 < len(buf) and buf[end : end + 2] != b"\x00\x00":
        end += 2
    return buf[offset:end].decode("utf-16-le", "replace")


def parse_legacy_info(buf: bytes) -> DeviceInfo:
    info = DeviceInfo(protocol="legacy")
    if len(buf) < 36:
        return info
    info.os_major, info.os_minor = buf[4], buf[5]
    info.build, info.cpu_type = struct.unpack("<HH", buf[6:10])
    info.partner_id = _u32(buf[16:20])
    name_off, plat_off, model_off = struct.unpack("<III", buf[24:36])
    info.name = _wstr_at(buf, name_off)
    info.platform = _wstr_at(buf, plat_off)
    info.model = _wstr_at(buf, model_off)
    return info


def parse_wm5_info(buf: bytes) -> DeviceInfo:
    info = DeviceInfo(protocol="wm5")
    p = 0
    info.guid = str(uuid.UUID(bytes_le=buf[0:16]))
    p = 16
    info.os_major, info.os_minor = struct.unpack("<II", buf[p : p + 8])
    p += 8
    n = _u32(buf[p : p + 4])
    info.name = buf[p + 4 : p + 4 + 2 * n].decode("utf-16-le", "replace").rstrip("\x00")
    p += 4 + 2 * n + 2
    info.build, info.cpu_type, _flags, info.partner_id, _id = struct.unpack("<IIIII", buf[p : p + 20])
    p += 20
    n = _u32(buf[p : p + 4])
    info.platform = buf[p + 4 : p + 4 + n].split(b"\x00")[0].decode("latin-1")
    p += 4 + n
    n = _u32(buf[p : p + 4])
    info.model = buf[p + 4 : p + 4 + n].split(b"\x00")[0].decode("latin-1")
    p += 4 + n + 1
    if p + 4 <= len(buf):
        comps = _u32(buf[p : p + 4])
        p += 4 + 8 * min(comps, 6)
    if p + 4 <= len(buf):
        info.password_key = _u32(buf[p : p + 4])
    return info


def _encode_password(password: str, key: int) -> bytes:
    raw = password.encode("utf-16-le")
    key &= 0xFF
    return bytes(b ^ key for b in raw)


class Session:
    """A live connection to the instrument.  Use as a context manager."""

    def __init__(self, password: str | None = None, rapi_version: str = "auto",
                 timeout: float = 45.0, device_index: int = 0, allow_write: bool = False, on_wait=None):
        self.allow_write = allow_write
        self.on_wait = on_wait  # called with a status message while waiting for the device
        self.connected_at: float | None = None
        self.password = password
        self.rapi_version = rapi_version
        self.timeout = timeout
        self.device_index = device_index
        self.link: UsbLink | None = None
        self.ppp: PPP | None = None
        self.stack: IPStack | None = None
        self.info: DeviceInfo | None = None
        self._ctrl: TcpConn | None = None
        self._stop = threading.Event()
        self._req_id = 0
        self._rapis: list[Rapi] = []

    # -- setup -----------------------------------------------------------------
    def __enter__(self):
        self.open()
        return self

    def __exit__(self, *exc):
        self.close()

    def open(self, attempts: int = 3):
        """Connect, retrying the whole handshake: right after a previous session the
        device sometimes brings PPP up but never opens its ActiveSync channel."""
        for n in range(1, attempts + 1):
            try:
                self._open_once(accept_timeout=min(self.timeout, 15.0))
                return
            except (TimeoutError, ConnectionError) as exc:
                if n == attempts:
                    raise
                log.warning("connection attempt %d failed (%s); retrying", n, exc)
                time.sleep(2.0)

    def _open_once(self, accept_timeout: float):
        self.link = UsbLink.open(self.device_index)
        try:
            leftover = self.link.handshake(on_wait=self.on_wait)
            self.ppp = PPP(self.link.write, LOCAL_IP, DEVICE_IP, on_ip=self._on_ip)
            self.stack = IPStack(self.ppp.send_ip, LOCAL_IP, DEVICE_IP)
            self.stack.listen(DCCM_PORT)
            self.stack.listen(RAPI_PORT)
            decoder = HdlcDecoder()
            self._stop = threading.Event()
            for frame in decoder.feed(leftover):
                self.ppp.handle_frame(frame)
            threading.Thread(target=self._reader, args=(self._stop, self.link, decoder, self.ppp, self.stack),
                             name="usb-reader", daemon=True).start()
            self.ppp.start()
            if not self.ppp.up_event.wait(20):
                raise TimeoutError("PPP link did not come up (LCP/IPCP negotiation failed)")
            conn = self.stack.accept([DCCM_PORT, RAPI_PORT], accept_timeout)
            if conn.lport == DCCM_PORT:
                self._legacy_handshake(conn)
            else:
                self._wm5_handshake(conn)
            self.connected_at = time.time()
            log.info("connected to '%s' (%s, Windows CE %d.%d)", self.info.name, self.info.model,
                     self.info.os_major, self.info.os_minor)
        except BaseException:
            self.close()
            raise

    def _on_ip(self, pkt: bytes):
        self.stack.handle_ip(pkt)

    @staticmethod
    def _reader(stop, link, decoder, ppp, stack):
        while not stop.is_set():
            try:
                data = link.read(4096, 200)
            except Exception as exc:  # noqa: BLE001
                if not stop.is_set():
                    log.error("USB read failed: %s", exc)
                stop.set()
                stack.abort_all()
                break
            if data:
                for frame in decoder.feed(data):
                    try:
                        ppp.handle_frame(frame)
                    except Exception:  # noqa: BLE001
                        log.exception("error handling frame")

    # -- legacy protocol ---------------------------------------------------------
    def _legacy_handshake(self, conn: TcpConn):
        log.info("device uses the legacy ActiveSync protocol (DCCM on port %d)", DCCM_PORT)
        self._ctrl = conn
        key = 0
        while True:
            hdr = _u32(conn.recv_exact(4, self.timeout))
            if hdr == 0:
                continue
            if hdr < 512:
                buf = conn.recv_exact(hdr, self.timeout)
                break
            key = hdr & 0xFF  # password challenge
        self.info = parse_legacy_info(buf)
        self.info.password_key = key
        if key:
            if not self.password:
                raise PasswordRequired("The device is password protected; pass --password")
            pw = _encode_password(self.password, key)
            conn.send(struct.pack("<H", len(pw)) + pw)
            if struct.unpack("<H", conn.recv_exact(2, self.timeout))[0] == 0:
                raise PermissionError("Device rejected the password")
        threading.Thread(target=self._legacy_pinger, args=(self._stop, conn), name="dccm-ping", daemon=True).start()
        threading.Thread(target=self._drain_ctrl, args=(self._stop, conn), name="dccm-reader", daemon=True).start()

    @staticmethod
    def _legacy_pinger(stop, ctrl):
        while not stop.wait(5):
            try:
                ctrl.send(struct.pack("<I", DCCM_PING))
            except Exception:  # noqa: BLE001
                return

    @staticmethod
    def _drain_ctrl(stop, ctrl):
        while not stop.is_set():
            try:
                data = ctrl.recv(4096, timeout=1.0)
            except TimeoutError:
                continue
            except Exception:  # noqa: BLE001
                return
            if not data:
                log.info("device closed the control connection")
                return
            if data != struct.pack("<I", DCCM_PING):
                log.debug("control channel: %s", data.hex())

    # -- WM5 protocol ------------------------------------------------------------
    def _wm5_handshake(self, conn: TcpConn):
        log.info("device uses the WM5-style ActiveSync protocol (control on port %d)", RAPI_PORT)
        self._ctrl = conn
        while True:
            req = _u32(conn.recv_exact(4, self.timeout))
            if req == 0:
                conn.send(struct.pack("<I", 3))
            elif req == 6:
                conn.send(struct.pack("<IIII", 7, 8, 4, 5))
            elif req == 4:
                size = _u32(conn.recv_exact(4, self.timeout))
                buf = conn.recv_exact(size, self.timeout)
                break
            else:
                log.warning("unknown handshake request 0x%08x", req)
        self.info = parse_wm5_info(buf)
        key = self.info.password_key
        if key == 0xFFFFFFFF:
            log.warning("device is locked; unlock it on the instrument's screen")
            conn.send(struct.pack("<I", 8))
            if _u32(conn.recv_exact(4, 300)) != 0:
                raise PermissionError("Device was not unlocked")
            conn.send(struct.pack("<II", 0, 0xC))
        elif key:
            if not self.password:
                raise PasswordRequired("The device is password protected; pass --password")
            pw = _encode_password(self.password, key)
            conn.send(struct.pack("<H", len(pw)) + pw)
            if struct.unpack("<H", conn.recv_exact(2, self.timeout))[0] == 0:
                raise PermissionError("Device rejected the password")
        threading.Thread(target=self._drain_ctrl, args=(self._stop, conn), name="ctrl-reader", daemon=True).start()

    # -- RAPI --------------------------------------------------------------------
    def _use_rapi2(self) -> bool:
        if self.rapi_version in ("1", "2"):
            return self.rapi_version == "2"
        # SynCE's rule: RAPI2 on WM5-style connections from OS 5.1 or later.
        return self.info.protocol == "wm5" and self.info.os_major > 4 and self.info.os_minor > 0

    def rapi(self) -> Rapi:
        """Open a new RAPI (remote API) channel to the device."""
        if self.info.protocol == "legacy":
            conn = self.stack.connect(DEVICE_IP, RAPI_PORT, self.timeout)
            if self.info.password_key and self.password:
                pw = _encode_password(self.password, self.info.password_key)
                conn.send(struct.pack("<H", len(pw)) + pw)
                if conn.recv_exact(1, self.timeout) == b"\x00":
                    raise PermissionError("Device rejected the password for RAPI")
        else:
            self._req_id += 1
            self._ctrl.send(struct.pack("<III", 5, 4, self._req_id))
            conn = self.stack.accept(RAPI_PORT, self.timeout)
            rid = _u32(conn.recv_exact(4, self.timeout))
            if rid != self._req_id:
                log.warning("RAPI connection id %d, expected %d", rid, self._req_id)
        r = Rapi(conn, v2=self._use_rapi2(), allow_write=self.allow_write)
        self._rapis.append(r)
        return r

    @property
    def alive(self) -> bool:
        """False once the USB reader has stopped (device unplugged, powered off or closed)."""
        return self.link is not None and not self._stop.is_set()

    # -- teardown -----------------------------------------------------------------
    def close(self):
        for r in self._rapis:
            try:
                r.close()
            except Exception:  # noqa: BLE001
                pass
        self._rapis.clear()
        if self._ctrl is not None:
            try:
                self._ctrl.close()
            except Exception:  # noqa: BLE001
                pass
            self._ctrl = None
        if self.ppp is not None:
            try:
                time.sleep(0.2)
                self.ppp.terminate(1.0)
            except Exception:  # noqa: BLE001
                pass
        self._stop.set()
        if self.ppp is not None:
            self.ppp.stop()
            self.ppp = None
        if self.stack is not None:
            self.stack.stop()
            self.stack = None
        if self.link is not None:
            time.sleep(0.3)
            self.link.close()
            self.link = None
