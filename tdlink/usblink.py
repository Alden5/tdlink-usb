"""USB transport for Windows CE "USB Sync" (ActiveSync serial-over-USB) devices.

The TruDefender FT/FTi enumerates as Microsoft's prototype "Generic Serial"
function (VID 0x045E, PID 0x00CE): one vendor-specific interface with a bulk
IN and a bulk OUT endpoint carrying a plain byte stream.  We drive it from user
space with libusb, so no kernel driver is needed on macOS, Linux or Windows
(on Windows the device must be bound to WinUSB, see README).
"""

from __future__ import annotations

import errno
import logging
import os
import sys
import threading
import time

import usb.core
import usb.util

log = logging.getLogger("tdlink.usb")

# Known (VID, PID) pairs for Windows CE serial-USB sync functions.
KNOWN_IDS = [
    (0x045E, 0x00CE),  # Microsoft "Generic Serial" / USB Sync (TruDefender FT/FTi)
]

SET_CONTROL_LINE_STATE = 0x22
DTR = 0x01


def _libusb_backend():
    """Find a libusb-1.0 backend on any platform."""
    import usb.backend.libusb1 as libusb1

    custom = os.environ.get("TDLINK_LIBUSB")
    if custom:
        be = libusb1.get_backend(find_library=lambda _n: custom)
        if be:
            return be
    be = libusb1.get_backend()
    if be:
        return be
    # Bundled libusb (pip install libusb-package) works on macOS/Windows/Linux.
    try:
        import libusb_package  # type: ignore

        be = libusb_package.get_libusb1_backend()
        if be:
            return be
    except ImportError:
        pass
    raise RuntimeError(
        "libusb-1.0 not found. Install it with 'pip install libusb-package' "
        "(or your system's libusb package), or set TDLINK_LIBUSB to the library's path."
    )


def find_devices():
    be = _libusb_backend()
    found = []
    for vid, pid in KNOWN_IDS:
        found.extend(usb.core.find(find_all=True, idVendor=vid, idProduct=pid, backend=be) or [])
    return found


def describe(dev) -> dict:
    def s(idx):
        try:
            return usb.util.get_string(dev, idx) if idx else ""
        except Exception:  # noqa: BLE001 - strings are optional
            return ""

    return {
        "vid": f"{dev.idVendor:04x}",
        "pid": f"{dev.idProduct:04x}",
        "bus": dev.bus,
        "address": dev.address,
        "manufacturer": s(dev.iManufacturer),
        "product": s(dev.iProduct),
        "serial": s(dev.iSerialNumber),
    }


def _is_timeout(exc: Exception) -> bool:
    if isinstance(exc, getattr(usb.core, "USBTimeoutError", ())):
        return True
    return getattr(exc, "errno", None) in (errno.ETIMEDOUT, 110, 60) or "timed out" in str(exc).lower()


class UsbLink:
    """Byte-stream link over the device's bulk endpoints."""

    def __init__(self, dev):
        self.dev = dev
        self._wlock = threading.Lock()
        self._closed = False
        self.ep_in = None
        self.ep_out = None
        self.intf = None

    @classmethod
    def open(cls, index: int = 0) -> "UsbLink":
        devs = find_devices()
        if not devs:
            raise RuntimeError(
                "No Windows CE USB-sync device found (looking for 045e:00ce). "
                "Is the instrument powered on and plugged in?"
            )
        if index >= len(devs):
            raise RuntimeError(f"Only {len(devs)} device(s) found; index {index} is out of range")
        link = cls(devs[index])
        link._setup()
        return link

    def _setup(self):
        dev = self.dev
        try:
            cfg = dev.get_active_configuration()
        except usb.core.USBError:
            cfg = None
        if cfg is None:
            dev.set_configuration()
            cfg = dev.get_active_configuration()
        intf = cfg[(0, 0)]
        self.intf = intf.bInterfaceNumber
        # Linux: the in-kernel 'ipaq' driver may own the interface.
        if sys.platform.startswith("linux"):
            try:
                if dev.is_kernel_driver_active(self.intf):
                    log.info("detaching kernel driver from interface %d", self.intf)
                    dev.detach_kernel_driver(self.intf)
            except (NotImplementedError, usb.core.USBError):
                pass
        usb.util.claim_interface(dev, self.intf)
        for ep in intf:
            if usb.util.endpoint_type(ep.bmAttributes) != usb.util.ENDPOINT_TYPE_BULK:
                continue
            if usb.util.endpoint_direction(ep.bEndpointAddress) == usb.util.ENDPOINT_IN:
                self.ep_in = self.ep_in or ep.bEndpointAddress
            else:
                self.ep_out = self.ep_out or ep.bEndpointAddress
        if self.ep_in is None or self.ep_out is None:
            raise RuntimeError("Device has no bulk IN/OUT endpoint pair")
        log.debug("claimed interface %d, IN=0x%02x OUT=0x%02x", self.intf, self.ep_in, self.ep_out)

    def set_dtr(self, on: bool, retries: int = 5):
        """Raise/lower DTR; the device only starts its ActiveSync chat after DTR goes up."""
        for attempt in range(retries):
            try:
                self.dev.ctrl_transfer(0x21, SET_CONTROL_LINE_STATE, DTR if on else 0, self.intf, None, 1000)
                return
            except usb.core.USBError as exc:
                log.debug("DTR request failed (%s), attempt %d", exc, attempt + 1)
                time.sleep(0.5)
        raise RuntimeError("Device did not accept the DTR control request")

    def write(self, data: bytes, timeout_ms: int = 3000):
        with self._wlock:
            if self._closed:
                raise ConnectionError("USB link closed")
            self.dev.write(self.ep_out, data, timeout_ms)

    def read(self, size: int = 4096, timeout_ms: int = 200) -> bytes:
        try:
            return bytes(self.dev.read(self.ep_in, size, timeout_ms))
        except usb.core.USBError as exc:
            if _is_timeout(exc):
                return b""
            raise

    def drain(self, seconds: float = 0.3):
        end = time.time() + seconds
        while time.time() < end:
            if not self.read(4096, 50):
                break

    def handshake(self, timeout: float = 45.0, on_wait=None) -> bytes:
        """Do the ActiveSync serial chat: device sends CLIENT, host answers CLIENTSERVER.

        Returns any bytes received after "CLIENT" (the start of PPP traffic).  If the
        device is slow to answer, on_wait(message) is called once (default: log it).
        """
        # Drop DTR first so a device left mid-session restarts the chat cleanly.
        try:
            self.set_dtr(False, retries=1)
        except RuntimeError:
            pass
        self.drain(0.5)
        time.sleep(0.5)
        self.set_dtr(True)
        buf = b""
        start = time.time()
        deadline = start + timeout
        told = False
        while time.time() < deadline:
            buf += self.read(4096, 250)
            if not told and time.time() - start > 3:
                told = True
                (on_wait or log.info)("Waiting for the instrument's ActiveSync client "
                                      "(about 20 s right after a previous connection)...")
            idx = buf.find(b"CLIENT")
            if idx >= 0:
                self.write(b"CLIENTSERVER")
                log.info("serial handshake complete (CLIENT -> CLIENTSERVER)")
                return buf[idx + 6 :]
            if b"\x7e" in buf and len(buf) > 40:
                # Already talking PPP (chat happened earlier); just continue.
                log.info("device already speaking PPP; skipping chat")
                return buf
        raise TimeoutError(
            "Device never sent 'CLIENT'. Make sure the instrument is on, not in a "
            "measurement screen, and that no other software (e.g. WMDC) holds the device."
        )

    def close(self):
        if self._closed:
            return
        try:
            self.set_dtr(False, retries=1)
        except Exception:  # noqa: BLE001
            pass
        with self._wlock:
            self._closed = True
        try:
            usb.util.release_interface(self.dev, self.intf)
        except Exception:  # noqa: BLE001
            pass
        usb.util.dispose_resources(self.dev)
