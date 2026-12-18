"""RAPI (Windows CE Remote API) client.

Read calls are always available.  Calls that change the device (write, delete,
move, copy, mkdir/rmdir, attributes) only work when the client was created with
allow_write=True (the CLI's --allow-write); otherwise they raise PermissionError.
Registry writes and the registry flush also need allow_write.  The flush and the
disk-space query run a small helper DLL on the device through CeRapiInvoke (see
helper.py); uploading it needs allow_write.  There is no general
process-launch or DLL-invoke command.

Command numbers and encodings follow SynCE librapi2 (backend_ops_1 for the
original protocol, backend_ops_2 for the RAPI2 protocol used by WM5+).
"""

from __future__ import annotations

import datetime as _dt
import logging
import struct
from dataclasses import dataclass

log = logging.getLogger("tdlink.rapi")

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x00000001
CREATE_ALWAYS = 2
OPEN_EXISTING = 3
FILE_ATTRIBUTE_NORMAL = 0x80
INVALID_HANDLE = 0xFFFFFFFF

FAF_ATTRIBUTES = 0x01
FAF_CREATION_TIME = 0x02
FAF_LASTWRITE_TIME = 0x08
FAF_SIZE_HIGH = 0x10
FAF_SIZE_LOW = 0x20
FAF_NAME = 0x80

ATTR_READONLY = 0x0001
ATTR_HIDDEN = 0x0002
ATTR_SYSTEM = 0x0004
ATTR_DIRECTORY = 0x0010
ATTR_ARCHIVE = 0x0020
ATTR_TEMPORARY = 0x0100  # also used for storage cards / mounted volumes
ATTR_ROMMODULE = 0x2000

WIN32_ERRORS = {
    2: "file not found", 3: "path not found", 5: "access denied", 6: "invalid handle",
    18: "no more files", 32: "sharing violation (file in use)", 87: "invalid parameter",
    80: "file already exists", 112: "disk full", 123: "invalid name", 145: "folder not empty",
    183: "already exists", 234: "more data", 259: "no more items",
}

# (v1, v2) command ids
CMD = {
    "FindAllFiles": (0x09, 0x1A),
    "GetFileAttributes": (0x03, 0x14),
    "CreateFile": (0x05, 0x16),
    "ReadFile": (0x06, 0x17),
    "CloseHandle": (0x08, 0x19),
    "GetVersionEx": (0x3B, 0x43),
    "GetStoreInformation": (0x29, 0x39),
    "GetSystemPowerStatusEx": (0x41, 0x49),
    "SetFilePointer": (0x15, 0x26),
    "GetSystemMemoryDivision": (0x28, None),  # not available in RAPI2
    "GetSystemInfo": (0x2F, None),
    "RapiInvoke": (0x45, None),
    # write operations (only with allow_write)
    "WriteFile": (0x07, 0x18),
    "SetEndOfFile": (0x16, 0x27),
    "CreateDirectory": (0x17, 0x28),
    "RemoveDirectory": (0x18, 0x29),
    "MoveFile": (0x1A, 0x2B),
    "CopyFile": (0x1B, 0x2C),
    "DeleteFile": (0x1C, 0x2D),
    "SetFileAttributes": (0x04, None),  # not available in RAPI2
    # registry (implemented for RAPI v1 only)
    "RegOpenKeyEx": (0x1E, None),
    "RegEnumKeyEx": (0x1F, None),
    "RegCreateKeyEx": (0x20, None),
    "RegCloseKey": (0x21, None),
    "RegDeleteKey": (0x22, None),
    "RegEnumValue": (0x23, None),
    "RegDeleteValue": (0x24, None),
    "RegQueryValueEx": (0x26, None),
    "RegSetValueEx": (0x27, None),
}

HKEY_ROOTS = {
    "HKEY_CLASSES_ROOT": 0x80000000, "HKCR": 0x80000000,
    "HKEY_CURRENT_USER": 0x80000001, "HKCU": 0x80000001,
    "HKEY_LOCAL_MACHINE": 0x80000002, "HKLM": 0x80000002,
    "HKEY_USERS": 0x80000003, "HKU": 0x80000003,
}
REG_TYPES = {0: "REG_NONE", 1: "REG_SZ", 2: "REG_EXPAND_SZ", 3: "REG_BINARY", 4: "REG_DWORD",
             7: "REG_MULTI_SZ"}
REG_TYPE_IDS = {v: k for k, v in REG_TYPES.items()}
ERROR_MORE_DATA = 234
ERROR_NO_MORE_ITEMS = 259

WRITE_CHUNK = 32768
INVOKE_SECOND_REPLY_WAIT = 1.0  # seconds


class RapiError(OSError):
    def __init__(self, msg, code=0):
        super().__init__(msg)
        self.code = code


def _err(op, code):
    return RapiError(f"{op} failed: {WIN32_ERRORS.get(code, 'error')} (code {code})", code)


_FILETIME_EPOCH = _dt.datetime(1601, 1, 1, tzinfo=_dt.timezone.utc)


def filetime_to_datetime(low, high):
    """Windows FILETIME (UTC) -> timezone-aware UTC datetime."""
    ft = (high << 32) | low
    if ft == 0:
        return None
    try:
        return _FILETIME_EPOCH + _dt.timedelta(microseconds=ft // 10)
    except OverflowError:
        return None


@dataclass
class FileEntry:
    name: str
    attributes: int
    size: int
    modified: _dt.datetime | None
    created: _dt.datetime | None

    @property
    def is_dir(self):
        return bool(self.attributes & ATTR_DIRECTORY)

    def to_dict(self):
        return {
            "name": self.name,
            "is_dir": self.is_dir,
            "size": self.size,
            "attributes": self.attributes,
            "modified": self.modified.isoformat() if self.modified else None,
            "created": self.created.isoformat() if self.created else None,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "FileEntry":
        def ts(v):
            if not v:
                return None
            t = _dt.datetime.fromisoformat(v)
            return t if t.tzinfo else t.replace(tzinfo=_dt.timezone.utc)
        return cls(d["name"], d["attributes"], d["size"], ts(d.get("modified")), ts(d.get("created")))


class _Reader:
    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def u32(self):
        if self.pos + 4 > len(self.data):
            raise RapiError("truncated RAPI reply")
        v = struct.unpack_from("<I", self.data, self.pos)[0]
        self.pos += 4
        return v

    def take(self, n):
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def optional(self):
        if self.u32() != 1:
            return None
        size = self.u32()
        if self.u32() != 1:
            return None
        return self.take(size)


def _u32(*vals):
    return b"".join(struct.pack("<I", v & 0xFFFFFFFF) for v in vals)


class Rapi:
    def __init__(self, conn, v2: bool, timeout: float = 60.0, allow_write: bool = False):
        self.conn = conn
        self.v2 = v2
        self.timeout = timeout
        self.allow_write = allow_write

    # -- encoding ---------------------------------------------------------------
    def _str(self, s: str) -> bytes:
        raw = s.encode("utf-16-le") + b"\x00\x00"
        if self.v2:
            return _u32(len(raw)) + raw
        return _u32(1, len(raw) // 2) + raw

    def _ostr(self, s: str) -> bytes:
        """'Optional' string encoding used by several v1 write calls (v2 uses the plain form)."""
        if self.v2:
            return self._str(s)
        raw = s.encode("utf-16-le") + b"\x00\x00"
        return _u32(1, len(raw), 1) + raw

    def _call(self, name: str, payload: bytes = b"") -> _Reader:
        cmd = CMD[name][1 if self.v2 else 0]
        if cmd is None:
            raise RapiError(f"{name} is not supported by the RAPI2 protocol")
        body = _u32(cmd) + payload
        self.conn.send(_u32(len(body)) + body)
        size = struct.unpack("<I", self.conn.recv_exact(4, self.timeout))[0]
        r = _Reader(self.conn.recv_exact(size, self.timeout))
        if not self.v2:
            if r.u32() == 1:
                hr = r.u32()
                if hr != 0:
                    raise RapiError(f"{name} failed with HRESULT 0x{hr:08x}", hr)
        return r

    # -- system information ---------------------------------------------------------
    def get_version(self) -> dict:
        r = self._call("GetVersionEx")
        r.u32()  # last error (unused)
        ok = r.u32()
        size = r.u32()
        data = r.take(size)
        if not ok or len(data) < 20:
            return {}
        _sz, major, minor, build, platform_id = struct.unpack_from("<IIIII", data)
        csd = data[20:].decode("utf-16-le", "replace").split("\x00")[0]
        return {"major": major, "minor": minor, "build": build, "platform_id": platform_id, "csd": csd}

    def get_store_information(self) -> dict | None:
        if self.v2:
            r = self._call("GetStoreInformation")
            r.u32()  # last error (unused)
            ok = r.u32()
            data = r.take(8)
        else:
            r = self._call("GetStoreInformation", _u32(1, 8, 0))
            r.u32()  # last error (unused)
            ok = r.u32()
            data = r.optional()
        if not ok or not data or len(data) < 8:
            return None
        total, free = struct.unpack("<II", data[:8])
        return {"total_bytes": total, "free_bytes": free}

    def get_power_status(self) -> dict | None:
        if self.v2:
            r = self._call("GetSystemPowerStatusEx", _u32(1))
            ok = r.u32()
            data = r.take(24)
        else:
            r = self._call("GetSystemPowerStatusEx", _u32(1, 24, 0) + _u32(1))
            r.u32()  # last error (unused)
            ok = r.u32()
            data = r.optional()
        if not ok or not data or len(data) < 24:
            return None
        (ac, flag, pct, _r1, life, full, _r2, bflag, bpct, _r3, blife, bfull) = struct.unpack("<BBBBIIBBBBII", data[:24])
        return {
            "ac_line": {0: "offline", 1: "online", 2: "backup power"}.get(ac, "unknown"),
            "battery_percent": None if pct == 255 else pct,
            "battery_flags": flag,
            "charging": bool(flag & 0x08) and flag != 0xFF,
            "backup_battery_percent": None if bpct == 255 else bpct,
        }

    def get_memory_division(self) -> dict | None:
        """How the device's RAM is split between storage (object store) and programs (RAPI v1 only)."""
        r = self._call("GetSystemMemoryDivision", _u32(1, 4, 0) * 3)
        r.u32()  # last error (unused)
        if not r.u32():
            return None
        values = [r.optional() for _ in range(3)]
        if any(v is None or len(v) < 4 for v in values):
            return None
        storage_pages, ram_pages, page_size = (struct.unpack("<I", v[:4])[0] for v in values)
        return {"storage_bytes": storage_pages * page_size, "program_bytes": ram_pages * page_size,
                "page_size": page_size}

    # -- files ------------------------------------------------------------------------
    def find_all_files(self, pattern: str) -> list[FileEntry]:
        flags = FAF_ATTRIBUTES | FAF_CREATION_TIME | FAF_LASTWRITE_TIME | FAF_SIZE_HIGH | FAF_SIZE_LOW | FAF_NAME
        r = self._call("FindAllFiles", self._str(pattern) + _u32(flags))
        if self.v2:
            r.u32()  # last error (unused)
            r.u32()  # unknown field
        count = r.u32()
        entries = []
        for _ in range(count):
            name_size = r.u32()
            attrs = r.u32()
            c_lo, c_hi = r.u32(), r.u32()
            m_lo, m_hi = r.u32(), r.u32()
            s_hi, s_lo = r.u32(), r.u32()
            raw = r.take(name_size if self.v2 else name_size * 2)
            name = raw.decode("utf-16-le", "replace").split("\x00")[0]
            entries.append(FileEntry(name, attrs, (s_hi << 32) | s_lo,
                                     filetime_to_datetime(m_lo, m_hi), filetime_to_datetime(c_lo, c_hi)))
        return entries

    def list_dir(self, path: str) -> list[FileEntry]:
        path = path.rstrip("\\")
        return self.find_all_files((path or "") + "\\*")

    def stat(self, path: str) -> FileEntry | None:
        """Details of one file or folder, or None if it doesn't exist."""
        path = path.rstrip("\\")
        if not path:
            return FileEntry("\\", ATTR_DIRECTORY, 0, None, None)
        if any(c in path for c in "*?"):
            return None
        name = path.split("\\")[-1].lower()
        for e in self.find_all_files(path):
            if e.name.lower() == name:
                return e
        return None

    def get_attributes(self, path: str) -> int | None:
        r = self._call("GetFileAttributes", self._str(path))
        r.u32()  # last error (unused)
        attrs = r.u32()
        return None if attrs == 0xFFFFFFFF else attrs

    def open_read(self, path: str) -> int:
        if self.v2:
            payload = self._str(path) + _u32(GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0)
        else:
            payload = _u32(GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0) + self._str(path)
        r = self._call("CreateFile", payload)
        last_error, handle = r.u32(), r.u32()
        if handle == INVALID_HANDLE:
            raise _err(f"open {path}", last_error)
        return handle

    def read(self, handle: int, size: int = 16384) -> bytes:
        if self.v2:
            payload = _u32(handle, size)
        else:
            payload = _u32(handle) + _u32(1, size, 0) + _u32(0)
        r = self._call("ReadFile", payload)
        last_error, ok, n = r.u32(), r.u32(), r.u32()
        if not ok:
            raise _err("read", last_error)
        return r.take(n)

    def seek(self, handle: int, offset: int) -> int:
        """Move the file pointer to an absolute offset (< 2 GB); returns the new position."""
        # v1: handle, offset, high dword, method; v2: handle, offset, "has high" flag, method
        r = self._call("SetFilePointer", _u32(handle, offset, 0, 0))
        last_error, pos = r.u32(), r.u32()
        if pos == 0xFFFFFFFF and last_error:
            raise _err("seek", last_error)
        return pos

    def read_range(self, path: str, offset: int, length: int | None, chunk: int = 65536):
        """Yield bytes [offset, offset+length) of a device file (length None = to the end)."""
        h = self.open_read(path)
        try:
            if offset:
                self.seek(h, offset)
            remaining = length
            while remaining is None or remaining > 0:
                data = self.read(h, chunk if remaining is None else min(chunk, remaining))
                if not data:
                    break
                if remaining is not None:
                    remaining -= len(data)
                yield data
        finally:
            self.close_handle(h)

    def close_handle(self, handle: int):
        r = self._call("CloseHandle", _u32(handle))
        r.u32()

    def read_file(self, path: str, chunk: int = 65536, progress=None):
        """Yield the contents of a device file in chunks; progress(bytes_so_far) is called per chunk."""
        done = 0
        for data in self.read_range(path, 0, None, chunk):
            done += len(data)
            if progress:
                progress(done)
            yield data

    # -- writes (require allow_write) ----------------------------------------------------
    def _require_write(self, what: str):
        if not self.allow_write:
            raise PermissionError(f"{what} changes the device; writes are disabled (use --allow-write)")
        log.warning("WRITE: %s", what)

    def _bool_call(self, name: str, payload: bytes, what: str):
        r = self._call(name, payload)
        last_error, ok = r.u32(), r.u32()
        if not ok:
            raise _err(what, last_error)

    def open_write(self, path: str, disposition: int = CREATE_ALWAYS) -> int:
        self._require_write(f"open {path} for writing")
        flags = _u32(GENERIC_WRITE, 0, disposition, FILE_ATTRIBUTE_NORMAL, 0)
        payload = self._str(path) + flags if self.v2 else flags + self._str(path)
        r = self._call("CreateFile", payload)
        last_error, handle = r.u32(), r.u32()
        if handle == INVALID_HANDLE:
            raise _err(f"create {path}", last_error)
        return handle

    def write(self, handle: int, data: bytes) -> int:
        if not self.allow_write:
            raise PermissionError("writes are disabled (use --allow-write)")
        if self.v2:
            payload = _u32(handle, len(data)) + data
        else:
            payload = _u32(handle) + _u32(1, len(data)) + data + _u32(0)
        r = self._call("WriteFile", payload)
        last_error, ok, n = r.u32(), r.u32(), r.u32()
        if not ok:
            raise _err("write", last_error)
        if n != len(data):
            raise RapiError(f"short write: {n} of {len(data)} bytes")
        return n

    def write_file(self, path: str, chunks, progress=None, disposition: int = CREATE_ALWAYS) -> int:
        """Create/overwrite a device file directly from an iterable of byte chunks."""
        h = self.open_write(path, disposition)
        done = 0
        try:
            for chunk in chunks:
                for i in range(0, len(chunk), WRITE_CHUNK):
                    done += self.write(h, chunk[i : i + WRITE_CHUNK])
                    if progress:
                        progress(done)
        finally:
            self.close_handle(h)
        return done

    def exists(self, path: str) -> bool:
        return self.get_attributes(path) is not None

    def delete_file(self, path: str):
        self._require_write(f"delete {path}")
        self._bool_call("DeleteFile", self._ostr(path), f"delete {path}")

    def create_directory(self, path: str):
        self._require_write(f"mkdir {path}")
        payload = self._str(path) if self.v2 else self._ostr(path) + _u32(0)
        self._bool_call("CreateDirectory", payload, f"mkdir {path}")

    def remove_directory(self, path: str):
        self._require_write(f"rmdir {path}")
        self._bool_call("RemoveDirectory", self._ostr(path), f"rmdir {path}")

    def move_file(self, src: str, dst: str):
        """Rename/move a file or folder (fails if dst exists)."""
        self._require_write(f"move {src} -> {dst}")
        self._bool_call("MoveFile", self._ostr(src) + self._ostr(dst), f"move {src} -> {dst}")

    def copy_file(self, src: str, dst: str, overwrite: bool = False):
        """Copy a file on the device itself (no data passes over USB)."""
        self._require_write(f"copy {src} -> {dst}")
        self._bool_call("CopyFile", self._ostr(src) + self._ostr(dst) + _u32(0 if overwrite else 1),
                        f"copy {src} -> {dst}")

    def set_attributes(self, path: str, attributes: int):
        self._require_write(f"set attributes of {path} to 0x{attributes:x}")
        self._bool_call("SetFileAttributes", _u32(attributes) + self._str(path), f"set attributes of {path}")

    def put_file(self, local_path: str, remote: str, verify: bool = True, progress=None) -> int:
        """Upload a local file safely (see put_bytes)."""
        with open(local_path, "rb") as fh:
            return self.put_bytes(fh.read(), remote, verify, progress)

    def put_bytes(self, data: bytes, remote: str, verify: bool = True, progress=None) -> int:
        """Upload bytes safely.

        Writes REMOTE.tdlink-part, optionally reads it back and compares, then swaps it
        into place (the old file is kept as REMOTE.tdlink-old until the swap succeeds),
        so a dropped connection never leaves a half-written REMOTE behind.
        """
        import hashlib

        tmp, old = remote + ".tdlink-part", remote + ".tdlink-old"
        for leftover in (tmp, old):
            if self.exists(leftover):
                self.delete_file(leftover)
        n = self.write_file(tmp, [data], progress)
        if verify:
            back = b"".join(self.read_file(tmp))
            if hashlib.sha256(back).digest() != hashlib.sha256(data).digest():
                self.delete_file(tmp)
                raise RapiError(f"verification failed for {remote}: device copy differs ({len(back)} vs {len(data)} bytes)")
        had_old = self.exists(remote)
        if had_old:
            self.move_file(remote, old)
        try:
            self.move_file(tmp, remote)
        except RapiError:
            if had_old:
                self.move_file(old, remote)
            raise
        if had_old:
            self.delete_file(old)
        return n


    # -- registry (RAPI v1) ---------------------------------------------------------------
    # Paths look like HKLM/Software/Vendor (HKEY_LOCAL_MACHINE etc. also accepted; / or \ separators).
    # Values are returned and accepted in JSON-friendly form: REG_SZ/REG_EXPAND_SZ -> str,
    # REG_DWORD -> int, REG_MULTI_SZ -> list of str, anything else -> hex string.

    def _reg_check(self, r: _Reader, what: str):
        r.u32()  # last error (registry calls report through the return value)
        ret = r.u32()
        if ret:
            raise _err(what, ret)

    def _reg_open(self, path: str, create: bool = False) -> tuple[int, bool]:
        """Return (handle, needs_close) for a registry path."""
        root, sub = parse_reg_path(path)
        if not sub:
            return root, False
        if create:
            self._require_write(f"create registry key {path}")
            r = self._call("RegCreateKeyEx", _u32(root) + self._str(sub) + _u32(0))
            self._reg_check(r, f"create key {path}")
            handle = r.u32()
            r.u32()  # disposition (created / opened existing)
            return handle, True
        r = self._call("RegOpenKeyEx", _u32(root) + self._str(sub))
        self._reg_check(r, f"open key {path}")
        return r.u32(), True

    def _reg_close(self, handle: int, needs_close: bool):
        if needs_close:
            r = self._call("RegCloseKey", _u32(handle))
            r.u32()
            r.u32()

    def _reg_enum_value(self, handle: int, index: int, data_size: int):
        r = self._call("RegEnumValue", _u32(handle, index) + _u32(1, 512, 0) + _u32(1, 4, 1, 256) + _u32(0)
                       + _u32(1, 4, 0) + _u32(1, data_size, 0) + _u32(1, 4, 1, data_size))
        r.u32()
        ret = r.u32()
        if ret:
            return ret, None
        name_raw, name_len = r.optional() or b"", r.optional()
        n = struct.unpack("<I", name_len[:4])[0] if name_len else len(name_raw) // 2
        vtype = struct.unpack("<I", (r.optional() or b"\0\0\0\0")[:4])[0]
        data = r.optional() or b""
        size = r.optional()
        if size:
            data = data[: struct.unpack("<I", size[:4])[0]]
        return 0, (name_raw[: n * 2].decode("utf-16-le", "replace"), vtype, data)

    def reg_list(self, path: str) -> dict:
        """Subkey names and values of a key: {"keys": [...], "values": [{"name", "type", "value"}]}."""
        if self.v2:
            raise RapiError("registry access is only implemented for RAPI v1 devices")
        handle, close = self._reg_open(path)
        try:
            keys, values = [], []
            for index in range(100000):
                r = self._call("RegEnumKeyEx", _u32(handle, index) + _u32(1, 512, 0) + _u32(1, 4, 1, 256)
                               + _u32(0, 0, 0, 0))
                r.u32()
                ret = r.u32()
                if ret == ERROR_NO_MORE_ITEMS:
                    break
                if ret:
                    raise _err(f"list subkeys of {path}", ret)
                name_raw, name_len = r.optional() or b"", r.optional()
                n = struct.unpack("<I", name_len[:4])[0] if name_len else len(name_raw) // 2
                keys.append(name_raw[: n * 2].decode("utf-16-le", "replace"))
            for index in range(100000):
                ret, item = self._reg_enum_value(handle, index, 16384)
                if ret == ERROR_MORE_DATA:
                    ret, item = self._reg_enum_value(handle, index, 1048576)
                if ret == ERROR_NO_MORE_ITEMS:
                    break
                if ret:
                    raise _err(f"list values of {path}", ret)
                name, vtype, data = item
                values.append({"name": name, "type": REG_TYPES.get(vtype, str(vtype)),
                               "value": decode_reg_value(vtype, data)})
            return {"keys": keys, "values": values}
        finally:
            self._reg_close(handle, close)

    def reg_get(self, path: str, name: str) -> dict:
        """One value of a key ("" = the key's default value)."""
        if self.v2:
            raise RapiError("registry access is only implemented for RAPI v1 devices")
        handle, close = self._reg_open(path)
        try:
            size = 16384
            while True:
                r = self._call("RegQueryValueEx", _u32(handle) + self._ostr(name) + _u32(0) + _u32(1, 4, 0)
                               + _u32(1, size, 0) + _u32(1, 4, 1, size))
                r.u32()
                ret = r.u32()
                if ret == ERROR_MORE_DATA and size < 4194304:
                    size *= 8
                    continue
                if ret:
                    raise _err(f"read value '{name}' of {path}", ret)
                vtype = struct.unpack("<I", (r.optional() or b"\0\0\0\0")[:4])[0]
                data = r.optional() or b""
                cb = r.optional()
                if cb:
                    data = data[: struct.unpack("<I", cb[:4])[0]]
                return {"name": name, "type": REG_TYPES.get(vtype, str(vtype)), "value": decode_reg_value(vtype, data)}
        finally:
            self._reg_close(handle, close)

    def reg_set(self, path: str, name: str, type_name: str, value) -> None:
        """Create or replace a value (creates the key if needed)."""
        if self.v2:
            raise RapiError("registry access is only implemented for RAPI v1 devices")
        vtype = REG_TYPE_IDS.get(type_name.upper())
        if vtype is None:
            raise ValueError(f"unknown registry type {type_name!r}; use one of {', '.join(REG_TYPE_IDS)}")
        data = encode_reg_value(vtype, value)
        self._require_write(f"set registry value {path} [{name}] = {type_name.upper()} {value!r}")
        handle, close = self._reg_open(path, create=True)
        try:
            if vtype == 4:
                payload = _u32(1, 4, 1) + data
            else:
                payload = _u32(1, len(data), 1) + data
            r = self._call("RegSetValueEx", _u32(handle) + self._ostr(name) + _u32(vtype) + payload + _u32(len(data)))
            self._reg_check(r, f"set value '{name}' of {path}")
        finally:
            self._reg_close(handle, close)

    def reg_delete_value(self, path: str, name: str) -> None:
        if self.v2:
            raise RapiError("registry access is only implemented for RAPI v1 devices")
        self._require_write(f"delete registry value {path} [{name}]")
        handle, close = self._reg_open(path)
        try:
            r = self._call("RegDeleteValue", _u32(handle) + self._ostr(name))
            self._reg_check(r, f"delete value '{name}' of {path}")
        finally:
            self._reg_close(handle, close)

    def reg_delete_key(self, path: str) -> None:
        """Delete a key and everything under it."""
        if self.v2:
            raise RapiError("registry access is only implemented for RAPI v1 devices")
        root, sub = parse_reg_path(path)
        if not sub:
            raise ValueError("refusing to delete a registry root")
        self._require_write(f"delete registry key {path}")
        parent, _, leaf = sub.rpartition("\\")
        handle, close = (root, False) if not parent else self._reg_open(f"{hex(root)}\\{parent}")
        try:
            r = self._call("RegDeleteKey", _u32(handle) + self._ostr(leaf))
            self._reg_check(r, f"delete key {path}")
        finally:
            self._reg_close(handle, close)

    def get_system_info(self) -> dict:
        r = self._call("GetSystemInfo", _u32(1, 36, 0))
        r.u32()  # last error
        data = r.optional() or b""
        if len(data) < 36:
            raise RapiError("GetSystemInfo returned no data")
        arch, _res, page, _mn, _mx, _mask, ncpu, ptype, _gran, level, rev = struct.unpack("<HHIIIIIIIHH", data[:36])
        return {"architecture": arch, "processor_type": ptype, "processor_level": level,
                "processor_revision": rev, "processors": ncpu, "page_size": page}

    def _invoke(self, dll: str, function: str, data: bytes = b"") -> tuple[int, int, bytes]:
        """CeRapiInvoke (block mode): load DLL on the device and call FUNCTION.

        Returns (HRESULT, last error, output bytes).  SynCE expects a second, empty reply
        packet, which must be read to keep the stream in step when a device sends it; the
        TruDefender never does, so only wait briefly for it.
        """
        body = _u32(CMD["RapiInvoke"][0], 0) + self._str(dll) + self._str(function) + _u32(len(data)) + data + _u32(0)
        self.conn.send(_u32(len(body)) + body)
        size = struct.unpack("<I", self.conn.recv_exact(4, self.timeout))[0]
        raw = self.conn.recv_exact(size, self.timeout)
        log.debug("invoke reply 1: %s", raw.hex())
        try:
            size2 = struct.unpack("<I", self.conn.recv_exact(4, INVOKE_SECOND_REPLY_WAIT))[0]
            log.debug("invoke reply 2: %s", self.conn.recv_exact(size2, self.timeout).hex())
        except TimeoutError:
            log.debug("invoke: no second reply packet")
        r = _Reader(raw)
        first = r.u32()
        if first == 1 and len(raw) >= 8 and len(raw) < 16:
            hr = r.u32()
            raise RapiError(f"CeRapiInvoke {dll}!{function} failed with HRESULT 0x{hr:08x}", hr)
        last_error = r.u32() if len(raw) >= 8 else 0
        hr = r.u32() if len(raw) >= 12 else 0x80004005
        out = b""
        if len(raw) >= 16:
            out = r.take(r.u32())
        return hr, last_error, out

    HELPER_FOLDER = "\\Temp"

    def _helper(self, purpose: str) -> str:
        """Path of the helper DLL on the device (see helper.py), uploading it if needed.

        Uploading counts as a write, so it needs allow_write; once uploaded (it lives in
        \\Temp, which is in RAM, until the next restart) read-only callers can use it too.
        """
        from . import helper

        if self.v2:
            raise RapiError(f"{purpose} is only implemented for RAPI v1 devices")
        remote = self.HELPER_FOLDER + "\\" + helper.DLL_NAME
        st = self.stat(remote)
        if st is not None and st.size == len(helper.DLL_BYTES) and b"".join(self.read_file(remote)) == helper.DLL_BYTES:
            return remote
        if not self.allow_write:
            raise PermissionError(f"{purpose} needs tdlink's 2 KB helper DLL in {self.HELPER_FOLDER}; "
                                  "it is uploaded the first time tdlink runs with --allow-write")
        arch = self.get_system_info()["architecture"]
        if arch != 5:  # PROCESSOR_ARCHITECTURE_ARM
            raise RapiError(f"{purpose} needs an ARM device (this one reports architecture {arch})")
        log.warning("WRITE: upload helper DLL %s", remote)
        if st is not None:
            self.delete_file(remote)
        self.put_bytes(helper.DLL_BYTES, remote)
        return remote

    def reg_flush(self) -> dict:
        """Write the registry (HKLM and HKCU hives) to storage so changes survive a restart."""
        from . import helper

        self._require_write("flush the registry to storage")
        remote = self._helper("registry flush")
        hr, last_error, _ = self._invoke(remote, helper.FLUSH_EXPORT)
        if hr & 0x80000000:
            raise RapiError(f"registry flush helper could not run (HRESULT 0x{hr:08x}, last error {last_error})", hr)
        hklm, hkcu = helper.decode_flush_result(hr)
        if hklm:
            raise _err("flush HKEY_LOCAL_MACHINE", hklm)
        return {"hklm": hklm, "hkcu": hkcu, "helper": remote}

    def disk_free(self, path: str) -> dict:
        """Capacity of the volume holding PATH: {free_bytes, total_bytes, total_free_bytes}."""
        from . import helper

        remote = self._helper("disk space")
        hr, last_error, out = self._invoke(remote, helper.DISKFREE_EXPORT,
                                           path.encode("utf-16-le") + b"\0\0")
        if hr & 0x80000000 or len(out) < 32:
            raise RapiError(f"disk space helper could not run (HRESULT 0x{hr:08x}, last error {last_error})", hr)
        res = helper.decode_diskfree(out)
        if not res["ok"]:
            raise _err(f"disk space of {path}", res["error"])
        return {k: res[k] for k in ("free_bytes", "total_bytes", "total_free_bytes")}

    def close(self):
        self.conn.close()


def delete_tree(rapi, path: str, on_delete=None):
    """Delete a file, or a folder and everything in it.

    Works with any client offering get_attributes/list_dir/delete_file/remove_directory
    (Rapi, or the CLI's RemoteRapi).  on_delete(path, is_dir) is called after each removal.
    """
    attrs = rapi.get_attributes(path)
    if attrs is None:
        raise RapiError(f"{path}: not found", 2)
    if attrs & ATTR_DIRECTORY:
        for e in rapi.list_dir(path):
            delete_tree(rapi, path.rstrip("\\") + "\\" + e.name, on_delete)
        rapi.remove_directory(path)
    else:
        try:
            rapi.delete_file(path)
        except RapiError as exc:
            if exc.code == 5 and attrs & ATTR_READONLY:
                raise RapiError(f"{path} is read-only; clear that first with: attrib \"{path}\" -r", 5) from None
            raise
    if on_delete:
        on_delete(path, bool(attrs & ATTR_DIRECTORY))


def parse_reg_path(path: str) -> tuple[int, str]:
    """'HKLM\\Software\\X' -> (0x80000002, 'Software\\X').

    Only backslash separates keys here: key names may contain '/' (e.g. 'RC2 40/128').
    The CLI converts '/' typed by the user before calling this.
    """
    path = path.strip("\\")
    head, _, rest = path.partition("\\")
    root = HKEY_ROOTS.get(head.upper())
    if root is None and head.lower().startswith("0x"):
        root = int(head, 16)  # internal form used by reg_delete_key
    if root is None:
        raise ValueError(f"registry path must start with HKLM, HKCU, HKCR or HKU (got {head!r})")
    return root, rest.strip("\\")


def decode_reg_value(vtype: int, data: bytes):
    if vtype in (1, 2):
        return data.decode("utf-16-le", "replace").split("\x00")[0]
    if vtype == 4 and len(data) >= 4:
        return struct.unpack("<I", data[:4])[0]
    if vtype == 7:
        return [x for x in data.decode("utf-16-le", "replace").split("\x00") if x]
    return data.hex()


def encode_reg_value(vtype: int, value) -> bytes:
    if vtype in (1, 2):
        return str(value).encode("utf-16-le") + b"\x00\x00"
    if vtype == 4:
        n = int(value, 0) if isinstance(value, str) else int(value)
        if not 0 <= n <= 0xFFFFFFFF:
            raise ValueError("REG_DWORD must be between 0 and 4294967295")
        return struct.pack("<I", n)
    if vtype == 7:
        items = value if isinstance(value, list) else [value]
        return "".join(str(x) + "\x00" for x in items).encode("utf-16-le") + b"\x00\x00"
    return bytes.fromhex(value) if isinstance(value, str) else bytes(value)
