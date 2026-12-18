"""Mount/unmount the server's WebDAV share with each OS's built-in WebDAV client."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import time


def dav_url(port: int) -> str:
    return f"http://127.0.0.1:{port}/tdlink/"


def _run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def mount(port: int, mountpoint: str | None = None) -> str:
    """Mount the share; returns where it was mounted (path or drive letter)."""
    url = dav_url(port)
    if sys.platform == "darwin":
        if mountpoint:
            os.makedirs(mountpoint, exist_ok=True)
            r = _run(["mount_webdav", "-S", "-v", "tdlink", url, mountpoint])
            if r.returncode:
                raise RuntimeError(f"mount_webdav failed: {r.stderr.strip() or r.stdout.strip()}")
            return mountpoint
        r = _run(["osascript", "-e", f'mount volume "{url}"'])
        if r.returncode:
            raise RuntimeError(f"Finder could not mount {url}: {r.stderr.strip()}")
        return find_mount(port) or "/Volumes/tdlink"
    if sys.platform.startswith("linux"):
        if mountpoint:
            raise RuntimeError(f"to mount at a path on Linux use davfs2:  sudo mount -t davfs {url} {mountpoint}")
        if not shutil.which("gio"):
            raise RuntimeError(f"'gio' not found. Open {url.replace('http', 'dav', 1)} in your file manager, "
                               f"or use davfs2:  sudo mount -t davfs {url} /mnt/tdlink")
        r = _run(["gio", "mount", url.replace("http://", "dav://", 1)])
        if r.returncode:
            raise RuntimeError(f"gio mount failed: {r.stderr.strip()}")
        return url.replace("http://", "dav://", 1)
    if os.name == "nt":
        target = mountpoint or "*"
        r = _run(["net", "use", target, url.rstrip("/"), "/persistent:no"])
        if r.returncode:
            raise RuntimeError("net use failed (is the 'WebClient' service running?): "
                               + (r.stderr.strip() or r.stdout.strip()))
        m = re.search(r"\b([A-Z]:)", r.stdout)
        return m.group(1) if m else target
    raise RuntimeError(f"don't know how to mount on {sys.platform}; open {url} in a WebDAV client")


def find_mount(port: int) -> str | None:
    needle = f"127.0.0.1:{port}"
    if os.name == "nt":
        r = _run(["net", "use"])
        for line in r.stdout.splitlines():
            if needle in line.replace("@", ":"):
                m = re.search(r"\b([A-Z]:)", line)
                if m:
                    return m.group(1)
        return None
    if sys.platform.startswith("linux") and shutil.which("gio"):
        r = _run(["gio", "mount", "-l"])
        if needle in r.stdout:
            return dav_url(port).replace("http://", "dav://", 1)
    r = _run(["mount"])
    for line in r.stdout.splitlines():
        if needle in line and " on " in line:
            rest = line.split(" on ", 1)[1]
            return re.split(r" \(| type ", rest)[0]
    return None


def unmount(port: int) -> str | None:
    where = find_mount(port)
    if where is None:
        return None
    if os.name == "nt":
        r = _run(["net", "use", where, "/delete", "/y"])
    elif where.startswith("dav://"):
        r = _run(["gio", "mount", "-u", where])
    elif sys.platform == "darwin":
        r = _run(["diskutil", "unmount", where])
        for _ in range(3):  # busy (a Finder window or app has a file open): retry, then force
            if r.returncode == 0:
                break
            time.sleep(1.5)
            r = _run(["diskutil", "unmount", where])
        if r.returncode:
            r = _run(["diskutil", "unmount", "force", where])
    else:
        r = _run(["umount", where])
        if r.returncode:
            time.sleep(1.5)
            r = _run(["umount", "-l", where])
    if r.returncode:
        raise RuntimeError(f"unmount failed: {r.stderr.strip() or r.stdout.strip()}")
    return where
