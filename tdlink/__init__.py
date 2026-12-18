"""tdlink - cross-platform USB file access for Windows CE instruments (read-only by default).

Built for the Thermo Scientific TruDefender FT/FTi, whose mini-USB port is an
ActiveSync "USB Sync" link (045e:00ce).  Everything (USB, PPP, TCP/IP,
ActiveSync, RAPI) runs in user space on top of libusb.
"""

from .session import DeviceInfo, PasswordRequired, Session
from .rapi import FileEntry, Rapi, RapiError

__all__ = ["Session", "DeviceInfo", "PasswordRequired", "Rapi", "RapiError", "FileEntry"]
__version__ = "0.1.0"
