"""Tiny Windows CE (ARM) helper DLL for things RAPI v1 cannot do by itself.

RAPI has CeRapiInvoke, which loads a DLL on the device and calls one of its exports as

    HRESULT Fn(DWORD cbIn, BYTE *pIn, DWORD *pcbOut, BYTE **ppOut, IRAPIStream *stream)

This module builds such a DLL directly as bytes (no compiler needed).  Exports:

TdlinkFlushRegistry  (no input)
    Calls RegFlushKey(HKEY_LOCAL_MACHINE) and RegFlushKey(HKEY_CURRENT_USER) so registry
    changes are written to flash, and returns (HKCU result << 16) | HKLM result.
    Windows CE 6 keeps a hive-based registry in RAM and only writes it back when the
    registry is flushed; RAPI has no flush command.

TdlinkDiskFree  (input: NUL-terminated UTF-16 path)
    Calls GetDiskFreeSpaceExW(path) and returns 32 bytes: BOOL ok, DWORD last error,
    then free-to-caller, total and total-free byte counts (little-endian uint64 each).
    RAPI v1 has no CeGetDiskFreeSpaceEx.

The code is 32-bit ARM (ARMv4T, interworking-safe calls through BX), position
independent (only PC-relative loads), and imports from coredll.dll by name.  Following
the CeRapiInvoke contract it frees pIn with LocalFree and allocates the output with
LocalAlloc (RAPI frees it).
"""

from __future__ import annotations

import hashlib
import struct

FLUSH_EXPORT = "TdlinkFlushRegistry"
DISKFREE_EXPORT = "TdlinkDiskFree"
IMPORTS = ["RegFlushKey", "GetDiskFreeSpaceExW", "LocalAlloc", "LocalFree", "GetLastError"]
HKLM, HKCU = 0x80000002, 0x80000001
E_OUTOFMEMORY = 0x8007000E
ERROR_INVALID_PARAMETER = 87

IMAGE_BASE = 0x10000000
FILE_ALIGN = 0x200
SECT_ALIGN = 0x1000
TEXT_RVA, DATA_RVA, RELOC_RVA = 0x1000, 0x2000, 0x3000

AL, EQ, NE = 0xE, 0x0, 0x1
SP, LR, PC, R12 = 13, 14, 15, 12


class _Asm:
    """A very small two-pass ARM assembler: just what the helper needs."""

    def __init__(self):
        self.items: list = []  # words, ("label", name), ("b", cond, label), ("ldrlit", rd, key), ("addpc", n)
        self._ncalls = 0

    def emit(self, word: int, cond: int = AL):
        self.items.append((word & 0x0FFFFFFF) | (cond << 28))

    def label(self, name: str):
        self.items.append(("label", name))

    # -- instructions --------------------------------------------------------------
    def mov(self, rd, rm, cond=AL):           self.emit(0x01A00000 | rd << 12 | rm, cond)
    def movi(self, rd, imm, cond=AL):         self.emit(0x03A00000 | rd << 12 | _imm8(imm), cond)
    def addi(self, rd, rn, imm, cond=AL):     self.emit(0x02800000 | rn << 16 | rd << 12 | _imm8(imm), cond)
    def subi(self, rd, rn, imm, cond=AL):     self.emit(0x02400000 | rn << 16 | rd << 12 | _imm8(imm), cond)
    def cmpi(self, rn, imm, cond=AL):         self.emit(0x03500000 | rn << 16 | _imm8(imm), cond)
    def ldr(self, rd, rn, off=0, cond=AL):    self.emit(0x05900000 | rn << 16 | rd << 12 | _off12(off), cond)
    def str_(self, rd, rn, off=0, cond=AL):   self.emit(0x05800000 | rn << 16 | rd << 12 | _off12(off), cond)
    def push(self, regs):                     self.emit(0x092D0000 | _mask(regs))
    def pop(self, regs):                      self.emit(0x08BD0000 | _mask(regs))
    def bx(self, rm, cond=AL):                self.emit(0x012FFF10 | rm, cond)
    def b(self, label, cond=AL):              self.items.append(("b", cond, label))

    def ldr_const(self, rd, value):
        self.items.append(("ldrlit", rd, ("const", value & 0xFFFFFFFF)))

    def call(self, name: str):
        """Call an import: r12 = IAT slot (PC-relative); r12 = *r12; mov lr, pc; bx r12."""
        self._ncalls += 1
        self.items.append(("ldrlit", R12, ("iat", name, self._ncalls)))
        self.items.append(("addpc", self._ncalls))
        self.ldr(R12, R12)
        self.mov(LR, PC)
        self.bx(R12)


def _imm8(v):
    assert 0 <= v < 256, v
    return v


def _off12(v):
    assert 0 <= v < 4096, v
    return v


def _mask(regs):
    m = 0
    for r in regs:
        m |= 1 << r
    return m


def _code(iat: dict[str, int]) -> tuple[bytes, dict[str, int]]:
    a = _Asm()
    # DllMain(hinst, reason, reserved): return TRUE
    a.label("DllMain")
    a.movi(0, 1)
    a.bx(LR)

    # HRESULT TdlinkFlushRegistry(cbIn, pIn, pcbOut, ppOut, stream)
    a.label(FLUSH_EXPORT)
    a.push([4, 5, LR])
    a.movi(4, 0)
    a.cmpi(2, 0); a.str_(4, 2, 0, NE)          # *pcbOut = 0
    a.cmpi(3, 0); a.str_(4, 3, 0, NE)          # *ppOut = NULL
    a.ldr_const(0, HKLM)
    a.call("RegFlushKey")
    a.mov(5, 0)
    a.ldr_const(0, HKCU)
    a.call("RegFlushKey")
    a.emit(0xE1850800)                          # orr r0, r5, r0, lsl #16
    a.pop([4, 5, LR])
    a.bx(LR)

    # HRESULT TdlinkDiskFree(cbIn, pIn = UTF-16 path, pcbOut, ppOut, stream)
    a.label(DISKFREE_EXPORT)
    a.push([4, 5, 6, 7, 8, LR])
    a.subi(SP, SP, 24)                          # 3 x ULARGE_INTEGER at sp, sp+8, sp+16
    a.mov(4, 1); a.mov(5, 2); a.mov(6, 3)       # r4 = pIn, r5 = pcbOut, r6 = ppOut
    a.movi(0, 0)
    a.cmpi(5, 0); a.str_(0, 5, 0, NE)
    a.cmpi(6, 0); a.str_(0, 6, 0, NE)
    for off in range(0, 24, 4):
        a.str_(0, SP, off)
    a.movi(7, 0)                                # ok = FALSE
    a.movi(8, ERROR_INVALID_PARAMETER)          # last error
    a.cmpi(4, 0)
    a.b("df_alloc", EQ)
    a.mov(0, 4); a.mov(1, SP); a.addi(2, SP, 8); a.addi(3, SP, 16)
    a.call("GetDiskFreeSpaceExW")
    a.mov(7, 0)
    a.movi(8, 0)
    a.cmpi(7, 0)
    a.b("df_free", NE)
    a.call("GetLastError")
    a.mov(8, 0)
    a.label("df_free")
    a.mov(0, 4)
    a.call("LocalFree")                         # the callee owns pIn
    a.label("df_alloc")
    a.movi(0, 0)                                # LMEM_FIXED
    a.movi(1, 32)
    a.call("LocalAlloc")
    a.cmpi(0, 0)
    a.b("df_oom", EQ)
    a.str_(7, 0, 0)
    a.str_(8, 0, 4)
    for off in range(0, 24, 4):
        a.ldr(1, SP, off)
        a.str_(1, 0, 8 + off)
    a.cmpi(6, 0); a.str_(0, 6, 0, NE)           # *ppOut = buffer
    a.movi(1, 32)
    a.cmpi(5, 0); a.str_(1, 5, 0, NE)           # *pcbOut = 32
    a.movi(0, 0)                                # S_OK
    a.b("df_out")
    a.label("df_oom")
    a.ldr_const(0, E_OUTOFMEMORY)
    a.label("df_out")
    a.addi(SP, SP, 24)
    a.pop([4, 5, 6, 7, 8, LR])
    a.bx(LR)
    return _assemble(a, iat)


def _assemble(a: _Asm, iat: dict[str, int]) -> tuple[bytes, dict[str, int]]:
    labels, addr = {}, 0
    for it in a.items:
        if isinstance(it, tuple) and it[0] == "label":
            labels[it[1]] = addr
        else:
            addr += 4
    code_len = addr
    keys = []
    for it in a.items:
        if isinstance(it, tuple) and it[0] == "ldrlit" and it[2] not in keys:
            keys.append(it[2])
    pool_at = {k: code_len + 4 * i for i, k in enumerate(keys)}
    words, addr, add_at = [], 0, {}
    for it in a.items:
        if isinstance(it, tuple) and it[0] == "label":
            continue
        if isinstance(it, int):
            words.append(it)
        elif it[0] == "b":
            _, cond, lab = it
            words.append((cond << 28) | 0x0A000000 | (((labels[lab] - (addr + 8)) >> 2) & 0xFFFFFF))
        elif it[0] == "ldrlit":
            disp = pool_at[it[2]] - (addr + 8)
            assert 0 <= disp < 4096
            words.append(0xE59F0000 | it[1] << 12 | disp)
        elif it[0] == "addpc":
            words.append(0xE08FC00C)            # add r12, pc, r12  (pc = this + 8)
            add_at[it[1]] = addr
        addr += 4
    pool = []
    for k in keys:
        if k[0] == "const":
            pool.append(k[1])
        else:
            _, name, n = k
            pool.append((iat[name] - (TEXT_RVA + add_at[n] + 8)) & 0xFFFFFFFF)
    return struct.pack(f"<{len(words) + len(pool)}I", *words, *pool), labels


def _pad(b: bytes, n: int) -> bytes:
    return b + b"\0" * (-len(b) % n)


def _aligned(n: int) -> int:
    return (n + FILE_ALIGN - 1) // FILE_ALIGN * FILE_ALIGN


def build_dll() -> bytes:
    # ---- .data: imports + exports ----
    d = bytearray()

    def put(blob: bytes, align: int = 4) -> int:
        while len(d) % align:
            d.append(0)
        off = len(d)
        d.extend(blob)
        return DATA_RVA + off

    def poke(rva: int, fmt: str, *vals):
        struct.pack_into(fmt, d, rva - DATA_RVA, *vals)

    n = len(IMPORTS)
    import_desc = put(b"\0" * 40)               # one descriptor + terminator
    ilt = put(b"\0" * 4 * (n + 1))
    iat_base = put(b"\0" * 4 * (n + 1))
    hint_names = [put(struct.pack("<H", 0) + name.encode() + b"\0", 2) for name in IMPORTS]
    coredll = put(b"COREDLL.dll\0")
    poke(import_desc, "<5I", ilt, 0, 0, coredll, iat_base)
    for i, hn in enumerate(hint_names):
        poke(ilt + 4 * i, "<I", hn)
        poke(iat_base + 4 * i, "<I", hn)
    iat = {name: iat_base + 4 * i for i, name in enumerate(IMPORTS)}

    text, labels = _code(iat)

    exports = sorted([FLUSH_EXPORT, DISKFREE_EXPORT])  # name table must be sorted
    export_dir = put(b"\0" * 40)
    eat = put(b"\0" * 4 * len(exports))
    enpt = put(b"\0" * 4 * len(exports))
    eot = put(b"\0" * 2 * len(exports), 2)
    dll_name = put(b"tdlinkhelper.dll\0")
    for i, name in enumerate(exports):
        poke(eat + 4 * i, "<I", TEXT_RVA + labels[name])
        poke(enpt + 4 * i, "<I", put(name.encode() + b"\0"))
        poke(eot + 2 * i, "<H", i)
    export_end = DATA_RVA + len(d)
    poke(export_dir, "<IIHHIIIIIII", 0, 0, 0, 0, dll_name, 1, len(exports), len(exports), eat, enpt, eot)
    data = bytes(d)
    assert len(text) <= SECT_ALIGN and len(data) <= SECT_ALIGN

    # A relocation table with a single no-op block: the code needs no fixups, but some
    # loaders refuse to rebase a DLL that has no relocation directory at all.
    reloc = struct.pack("<IIHH", TEXT_RVA, 12, 0, 0)

    sections = [  # name, rva, raw, characteristics
        (b".text", TEXT_RVA, text, 0x60000020),    # code | execute | read
        (b".data", DATA_RVA, data, 0xC0000040),    # initialized data | read | write
        (b".reloc", RELOC_RVA, reloc, 0x42000040),  # initialized data | discardable | read
    ]
    header_size = FILE_ALIGN
    size_of_image = RELOC_RVA + SECT_ALIGN

    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = struct.pack("<4sHHIIIHH", b"PE\0\0", 0x01C0, len(sections), 0, 0, 0, 0xE0, 0x2302)

    dirs = [(0, 0)] * 16
    dirs[0] = (export_dir, export_end - export_dir)
    dirs[1] = (import_desc, 40)
    dirs[5] = (RELOC_RVA, len(reloc))
    dirs[12] = (iat_base, 4 * (n + 1))
    opt = struct.pack(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        0x10B, 6, 0,                                # PE32, linker version
        _aligned(len(text)), _aligned(len(data)) + _aligned(len(reloc)), 0,
        TEXT_RVA + labels["DllMain"], TEXT_RVA, DATA_RVA,
        IMAGE_BASE, SECT_ALIGN, FILE_ALIGN,
        4, 0, 1, 0, 5, 1,                           # OS 4.0, image 1.0, subsystem 5.01
        0, size_of_image, header_size, 0,
        9, 0,                                       # IMAGE_SUBSYSTEM_WINDOWS_CE_GUI
        0x10000, 0x1000, 0x100000, 0x1000, 0, 16,
    ) + b"".join(struct.pack("<II", *x) for x in dirs)
    assert len(opt) == 0xE0

    sect_hdrs, body, raw_ptr = b"", b"", header_size
    for name, rva, raw, chars in sections:
        sect_hdrs += struct.pack("<8sIIIIIIHHI", name, len(raw), rva, _aligned(len(raw)), raw_ptr,
                                 0, 0, 0, 0, chars)
        body += _pad(raw, FILE_ALIGN)
        raw_ptr += _aligned(len(raw))
    headers = bytes(dos) + coff + opt + sect_hdrs
    assert len(headers) <= header_size
    return _pad(headers, FILE_ALIGN) + body


DLL_BYTES = build_dll()
DLL_NAME = f"tdlink-helper-{hashlib.sha256(DLL_BYTES).hexdigest()[:8]}.dll"


def decode_flush_result(hr: int) -> tuple[int, int]:
    """Split TdlinkFlushRegistry's return value into (HKLM error code, HKCU error code)."""
    return hr & 0xFFFF, (hr >> 16) & 0xFFFF


def decode_diskfree(out: bytes) -> dict:
    """TdlinkDiskFree's 32-byte output -> {ok, error, free_bytes, total_bytes, total_free_bytes}."""
    ok, err, avail, total, tfree = struct.unpack("<IIQQQ", out[:32])
    return {"ok": bool(ok), "error": err, "free_bytes": avail, "total_bytes": total, "total_free_bytes": tfree}
