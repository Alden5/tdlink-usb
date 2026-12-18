"""Command-line interface: python -m tdlink <command> ..."""

from __future__ import annotations

import argparse
import cmd
import json
import logging
import os
import shlex
import signal
import sys
import time

from .rapi import (ATTR_ARCHIVE, ATTR_DIRECTORY, ATTR_HIDDEN, ATTR_READONLY, ATTR_ROMMODULE, ATTR_SYSTEM,
                   ATTR_TEMPORARY, REG_TYPE_IDS, RapiError, delete_tree, encode_reg_value, parse_reg_path)
from .client import RemoteSession, ServerClient, find_server, start_server, wait_until_gone
from .mount import dav_url, find_mount, mount, unmount
from .server import DEFAULT_PORT, LOG_FILE, InProcessServer, read_state, serve
from .session import DEVICE_IP, LOCAL_IP, PasswordRequired, Session
from .usblink import describe, find_devices

SERVER_COMMANDS = {"serve", "status", "stop", "mount", "unmount"}


def devpath(p: str | None, cwd: str = "\\") -> str:
    """Normalise a device path: accepts / or \\, relative to cwd."""
    if not p:
        return cwd
    p = p.replace("/", "\\")
    if not p.startswith("\\"):
        p = cwd.rstrip("\\") + "\\" + p
    parts = []
    for part in p.split("\\"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    return "\\" + "\\".join(parts)


def join(a: str, b: str) -> str:
    return a.rstrip("\\") + "\\" + b


def human(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


def status(msg: str):
    print(msg, file=sys.stderr, flush=True)


# --------------------------------------------------------------------------- actions
def _mb(n: int) -> str:
    return f"{n / 1048576:.1f} MB"


# Storage Manager profiles that are card slots: shown even when empty.
CARD_PROFILES = ("SDMemory", "MMC")
STORAGE_KEY = "HKLM\\System\\StorageManager\\Profiles"


def collect_storage(rapi, root) -> tuple[list, str | None]:
    """Storage volumes: card slots (inserted or empty) and every mounted volume, with capacity.

    Returns (volumes, note); note explains missing capacity figures, if any.
    """
    mounted = {e.name.lower(): e.name for e in root if e.is_dir and e.attributes & ATTR_TEMPORARY}
    slots = []  # (folder, description, profile)
    if not rapi.v2:
        try:
            for prof in rapi.reg_list(STORAGE_KEY)["keys"]:
                vals = {v["name"].lower(): v["value"] for v in rapi.reg_list(f"{STORAGE_KEY}\\{prof}")["values"]}
                if isinstance(vals.get("folder"), str) and vals["folder"]:
                    slots.append((vals["folder"], vals.get("name") or prof, prof))
        except (RapiError, ValueError):
            slots = []
    vols, seen = [], set()
    for folder, desc, prof in slots:
        if folder.lower() in seen or (folder.lower() not in mounted and prof not in CARD_PROFILES):
            continue
        seen.add(folder.lower())
        vols.append({"folder": "\\" + mounted.get(folder.lower(), folder), "description": desc, "profile": prof,
                     "card_slot": prof in CARD_PROFILES, "mounted": folder.lower() in mounted})
    for low, name in mounted.items():
        if low not in seen:
            vols.append({"folder": "\\" + name, "description": None, "profile": None,
                         "card_slot": False, "mounted": True})
    vols.sort(key=lambda v: not v["card_slot"])  # card slots first
    note = None
    for v in vols:
        if not v["mounted"]:
            continue
        try:
            df = rapi.disk_free(v["folder"])
            v.update(total_bytes=df["total_bytes"], free_bytes=df["total_free_bytes"],
                     used_bytes=df["total_bytes"] - df["total_free_bytes"])
        except PermissionError as exc:
            note = str(exc)
        except (RapiError, ValueError) as exc:
            v["error"] = str(exc)
    return vols, note


def collect_info(sess, rapi, device_index: int = 0) -> dict:
    """Everything `tdlink info` shows, as a nested dict (also the --json output)."""
    def ask(fn):
        try:
            return fn()
        except (RapiError, ConnectionError, TimeoutError, PermissionError, ValueError):
            return None  # ValueError: an older tdlink server that lacks this query

    i = sess.info
    ver = ask(rapi.get_version) or {}
    mem = ask(rapi.get_memory_division)
    store = ask(rapi.get_store_information)
    power = ask(rapi.get_power_status)
    root = ask(lambda: rapi.list_dir("\\")) or []
    devs = find_devices()
    usb = devs[device_index] if device_index < len(devs) else None
    server = getattr(sess, "server_status", None)
    since = server.get("connected_since") if server else getattr(sess, "connected_at", None)

    system = {
        "windows_ce": f"{ver.get('major', i.os_major)}.{ver.get('minor', i.os_minor)}",
        "build": ver.get("build") or i.build,
        "processor": i.cpu_name,
    }
    if ver.get("csd"):
        system["service_pack"] = ver["csd"]
    if mem:
        system["ram"] = {"total_bytes": mem["storage_bytes"] + mem["program_bytes"],
                         "storage_bytes": mem["storage_bytes"], "program_bytes": mem["program_bytes"]}
    if store:
        system["object_store"] = store
    # Many devices (including the TruDefender) don't report power; only show real values.
    if power and (power["battery_percent"] is not None or power["battery_flags"] != 0xFF):
        system["power"] = power
    storage, storage_note = ask(lambda: collect_storage(rapi, root)) or ([], None)
    return {
        "device": {"name": i.name, "model": i.model, "platform": i.platform},
        "system": system,
        # Windows CE marks mounted storage (cards, flash volumes) with the "temporary" attribute.
        "storage_cards": ["\\" + e.name for e in root if e.is_dir and e.attributes & ATTR_TEMPORARY],
        "storage": storage,
        "storage_note": storage_note,
        "connection": {
            "usb_id": "045e:00ce",
            "usb_location": f"bus {usb.bus}, address {usb.address}" if usb else None,
            "activesync_protocol": "legacy (DCCM on port 5679)" if i.protocol == "legacy"
                                   else "WM5-style (port 990)",
            "rapi_version": 2 if rapi.v2 else 1,
            "link": f"PPP {LOCAL_IP} <-> {DEVICE_IP}",
            "access": f"tdlink server on port {server['port']}" if server else "direct USB",
            "connected_since": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(since)) if since else None,
            "writes_enabled": bool(rapi.allow_write),
        },
    }


def do_info(sess, rapi, as_json=False, device_index=0):
    info = collect_info(sess, rapi, device_index)
    if as_json:
        print(json.dumps(info, indent=2))
        return
    d, sy, c = info["device"], info["system"], info["connection"]
    rows = [
        ("Device", None),
        ("Name", d["name"]), ("Model", d["model"]), ("Platform", d["platform"]),
        ("System", None),
        ("Windows CE", f"{sy['windows_ce']}, build {sy['build']}" + (f" ({sy['service_pack']})"
                                                                    if sy.get("service_pack") else "")),
        ("Processor", sy["processor"]),
    ]
    if "ram" in sy:
        r = sy["ram"]
        rows.append(("RAM", f"{_mb(r['total_bytes'])}: {_mb(r['storage_bytes'])} storage, "
                            f"{_mb(r['program_bytes'])} programs"))
    if "object_store" in sy:
        o = sy["object_store"]
        rows.append(("Object store", f"{_mb(o['total_bytes'])}, {_mb(o['free_bytes'])} free"))
    if "power" in sy:
        p = sy["power"]
        batt = f"battery {p['battery_percent']}%" if p["battery_percent"] is not None else "battery unknown"
        rows.append(("Power", f"AC {p['ac_line']}, {batt}" + (", charging" if p["charging"] else "")))
    else:
        rows.append(("Power", "not reported by the device"))
    rows.append(("Storage", None))
    for v in info["storage"]:
        label = v["folder"].lstrip("\\")
        kind = v["description"] or "volume"
        if not v["mounted"]:
            rows.append((label, f"{kind}: no card inserted" if v["card_slot"] else f"{kind}: not mounted"))
        elif "total_bytes" in v:
            t, u = v["total_bytes"], v["used_bytes"]
            pct = f" ({100 * u / t:.0f}%)" if t else ""
            rows.append((label, f"{kind}: {human(u)} used of {human(t)}{pct}, {human(v['free_bytes'])} free"))
        else:
            rows.append((label, f"{kind}: inserted" + (f" (capacity unavailable: {v['error']})" if v.get("error") else "")))
    if not info["storage"]:
        rows.append(("Cards", "none found"))
    if info.get("storage_note"):
        rows.append(("Capacity", "needs tdlink's 2 KB helper on the instrument: run 'tdlink --allow-write info' once "
                                 "(with the server, start it with 'tdlink --allow-write serve')"))
    rows += [
        ("Connection", None),
        ("USB", c["usb_id"] + (f" ({c['usb_location']})" if c["usb_location"] else "")),
        ("ActiveSync", f"{c['activesync_protocol']}, RAPI v{c['rapi_version']}"),
        ("Link", c["link"]),
        ("Access", c["access"] + (", writes enabled" if c["writes_enabled"] else ", read-only")),
    ]
    if c["connected_since"]:
        rows.append(("Connected", c["connected_since"]))
    width = max(len(k) for k, v in rows if v is not None)
    for k, v in rows:
        print(k if v is None else f"  {k:<{width}}  {v}")


def do_ls(rapi, path, as_json=False):
    entries = sorted(rapi.list_dir(path), key=lambda e: (not e.is_dir, e.name.lower()))
    if not entries and path != "\\":
        attrs = rapi.get_attributes(path)
        if attrs is None:
            raise RapiError(f"{path}: not found")
        if not attrs & ATTR_DIRECTORY:  # a single file: show just that file
            parent, _, leaf = path.rstrip("\\").rpartition("\\")
            entries = [e for e in rapi.list_dir(parent or "\\") if e.name.lower() == leaf.lower()]
    if as_json:
        print(json.dumps([e.to_dict() for e in entries], indent=2))
        return
    for e in entries:
        when = e.modified.astimezone().strftime("%Y-%m-%d %H:%M") if e.modified else " " * 16
        size = "<DIR>" if e.is_dir else human(e.size)
        print(f"{when}  {size:>10}  {e.name}{chr(92) if e.is_dir else ''}")
    print(f"{len(entries)} item(s) in {path}", file=sys.stderr)


def do_tree(rapi, path, depth, indent=""):
    try:
        entries = sorted(rapi.list_dir(path), key=lambda e: (not e.is_dir, e.name.lower()))
    except RapiError as exc:
        print(f"{indent}[{exc}]")
        return
    for e in entries:
        print(f"{indent}{e.name}{chr(92) if e.is_dir else ''}" + ("" if e.is_dir else f"  ({human(e.size)})"))
        if e.is_dir and depth > 1:
            do_tree(rapi, join(path, e.name), depth - 1, indent + "    ")


def get_file(rapi, remote, local, size=None, mtime=None):
    os.makedirs(os.path.dirname(os.path.abspath(local)), exist_ok=True)
    tmp = local + ".part"
    n = 0
    with open(tmp, "wb") as fh:
        for chunk in rapi.read_file(remote, progress=_progress(size)):
            fh.write(chunk)
            n += len(chunk)
    os.replace(tmp, local)
    if mtime:
        ts = mtime.timestamp()
        os.utime(local, (ts, ts))
    _clear_progress()
    return n


def do_get(rapi, remote, local=None):
    name = remote.rstrip("\\").split("\\")[-1]
    local = local or name
    if os.path.isdir(local):
        local = os.path.join(local, name)
    attrs = rapi.get_attributes(remote)
    if attrs is None:
        raise RapiError(f"{remote}: not found")
    if attrs & ATTR_DIRECTORY:
        raise RapiError(f"{remote} is a folder; use 'pull' to copy folders")
    parent = remote.rstrip("\\").rpartition("\\")[0] or "\\"
    entry = next((e for e in rapi.list_dir(parent) if e.name.lower() == name.lower()), None)
    n = get_file(rapi, remote, local, entry.size if entry else None, entry.modified if entry else None)
    status(f"{remote} -> {local} ({human(n)})")


def do_pull(rapi, remote, local, include_rom=False):
    ok = failed = 0
    total = 0
    stack = [(remote, local)]
    while stack:
        rdir, ldir = stack.pop()
        try:
            entries = rapi.list_dir(rdir)
        except RapiError as exc:
            status(f"  ! cannot list {rdir}: {exc}")
            failed += 1
            continue
        os.makedirs(ldir, exist_ok=True)
        for e in entries:
            rpath = join(rdir, e.name)
            lpath = os.path.join(ldir, _safe_name(e.name))
            if e.is_dir:
                stack.append((rpath, lpath))
                continue
            if e.attributes & ATTR_ROMMODULE and not include_rom:
                continue
            if os.path.exists(lpath) and os.path.getsize(lpath) == e.size and e.modified and \
                    abs(os.path.getmtime(lpath) - e.modified.timestamp()) < 2:
                ok += 1
                continue
            try:
                n = get_file(rapi, rpath, lpath, e.size, e.modified)
                total += n
                ok += 1
                status(f"  {rpath}  ({human(n)})")
            except (RapiError, OSError) as exc:
                failed += 1
                status(f"  ! {rpath}: {exc}")
    status(f"Done: {ok} file(s) copied or up to date, {failed} failed, {human(total)} transferred -> {local}")
    return failed


# --------------------------------------------------------------------------- write actions
# All of these need --allow-write (the RAPI client refuses otherwise).
WRITE_COMMANDS = {"put", "push", "mkdir", "rm", "mv", "cp", "attrib"}


def _is_dir(rapi, path):
    if path == "\\":
        return True
    attrs = rapi.get_attributes(path)
    return attrs is not None and bool(attrs & ATTR_DIRECTORY)


def _progress(total=None):
    """Return a progress(bytes_done) callback that redraws one status line (only on a terminal)."""
    start, last = time.time(), [0.0]

    def progress(done):
        now = time.time()
        if now - last[0] > 0.5 and sys.stderr.isatty():
            last[0] = now
            rate = done / max(now - start, 1e-3)
            of = f"/{human(total)}" if total else ""
            print(f"\r  {human(done)}{of}  {human(rate)}/s   ", end="", file=sys.stderr, flush=True)
    return progress


def _clear_progress():
    if sys.stderr.isatty():
        print("\r" + " " * 50 + "\r", end="", file=sys.stderr)


def do_put(rapi, local, remote, verify=True, want_dir=False):
    """Upload LOCAL to REMOTE; want_dir=True (path given with a trailing slash) means REMOTE must be a folder."""
    if not os.path.isfile(local):
        raise ValueError(f"{local}: no such local file")
    if _is_dir(rapi, remote):
        remote = join(remote, os.path.basename(local))
    elif want_dir:
        raise ValueError(f"{remote} is not an existing folder (create it with mkdir first)")
    n = rapi.put_file(local, remote, verify=verify, progress=_progress(os.path.getsize(local)))
    _clear_progress()
    status(f"{local} -> {remote} ({human(n)}{', verified' if verify else ''})")


def do_mkdir(rapi, path):
    parts = path.strip("\\").split("\\")
    cur = ""
    for part in parts:
        cur += "\\" + part
        if not _is_dir(rapi, cur):
            rapi.create_directory(cur)
            status(f"created {cur}")


def do_push(rapi, local_dir, remote_dir, verify=True):
    if not os.path.isdir(local_dir):
        raise ValueError(f"{local_dir}: no such local folder")
    ok = failed = 0
    for root, dirs, files in os.walk(local_dir):
        dirs.sort()
        rel = os.path.relpath(root, local_dir)
        rdir = remote_dir if rel == "." else join(remote_dir, rel.replace(os.sep, "\\"))
        do_mkdir(rapi, rdir)
        for name in sorted(files):
            if name == ".DS_Store":
                continue
            try:
                do_put(rapi, os.path.join(root, name), join(rdir, name), verify)
                ok += 1
            except (RapiError, OSError, ValueError) as exc:
                failed += 1
                status(f"  ! {name}: {exc}")
    status(f"Done: {ok} file(s) uploaded, {failed} failed -> {remote_dir}")
    return failed


def do_rm(rapi, path, recursive=False):
    if path == "\\":
        raise ValueError("refusing to remove the device root")
    attrs = rapi.get_attributes(path)
    if attrs is None:
        raise RapiError(f"{path}: not found")
    if attrs & ATTR_DIRECTORY and not recursive:
        if rapi.list_dir(path):
            raise ValueError(f"{path} is not empty; use rm -r to delete it and its contents")
        rapi.remove_directory(path)
        status(f"removed folder {path}")
        return
    delete_tree(rapi, path, lambda p, is_dir: status(f"{'removed folder' if is_dir else 'deleted'} {p}"))


def do_mv(rapi, src, dst):
    if _is_dir(rapi, dst):
        dst = join(dst, src.rstrip("\\").split("\\")[-1])
    rapi.move_file(src, dst)
    status(f"moved {src} -> {dst}")


def do_cp(rapi, src, dst, overwrite=False):
    if _is_dir(rapi, dst):
        dst = join(dst, src.rstrip("\\").split("\\")[-1])
    rapi.copy_file(src, dst, overwrite)
    status(f"copied {src} -> {dst} (on the device)")


ATTR_LETTERS = {"r": ATTR_READONLY, "h": ATTR_HIDDEN, "s": ATTR_SYSTEM, "a": ATTR_ARCHIVE}


def do_attrib(rapi, path, changes):
    attrs = rapi.get_attributes(path)
    if attrs is None:
        raise RapiError(f"{path}: not found")
    if changes:
        new = attrs
        for c in changes:
            if len(c) != 2 or c[0] not in "+-" or c[1].lower() not in ATTR_LETTERS:
                raise ValueError(f"bad attribute change {c!r}; use +r -r +h -h +s -s +a -a")
            bit = ATTR_LETTERS[c[1].lower()]
            new = new | bit if c[0] == "+" else new & ~bit
        rapi.set_attributes(path, new & ~ATTR_DIRECTORY)
        attrs = rapi.get_attributes(path)
    flags = "".join(k.upper() if attrs & v else "-" for k, v in ATTR_LETTERS.items())
    print(f"{flags}  0x{attrs:04x}  {path}")


def _safe_name(name: str) -> str:
    bad = '<>:"|?*' if os.name == "nt" else ""
    return "".join("_" if c in bad else c for c in name)


# --------------------------------------------------------------------------- registry
REG_WRITE_COMMANDS = {"set", "rm", "rmkey", "flush"}
ROOT_NAMES = {0x80000000: "HKEY_CLASSES_ROOT", 0x80000001: "HKEY_CURRENT_USER",
              0x80000002: "HKEY_LOCAL_MACHINE", 0x80000003: "HKEY_USERS"}


def reg_path(user_path: str) -> str:
    """Registry path as typed by the user: / or \\ both separate keys."""
    return user_path.replace("/", "\\")


def reg_display(path: str) -> str:
    root, sub = parse_reg_path(path)
    return ROOT_NAMES[root] + ("\\" + sub if sub else "")


def _value_name(name: str | None) -> str:
    return "" if name in (None, "@", "(default)") else name


def fmt_reg_value(v: dict) -> str:
    val, t = v["value"], v["type"]
    if t == "REG_DWORD":
        return f"{val} (0x{val:08x})"
    if t in ("REG_SZ", "REG_EXPAND_SZ"):
        return json.dumps(val, ensure_ascii=False)
    if t == "REG_MULTI_SZ":
        return " | ".join(json.dumps(x, ensure_ascii=False) for x in val)
    n = len(val) // 2
    shown = " ".join(val[i:i + 2] for i in range(0, min(len(val), 64), 2))
    return shown + (f" ... ({n} bytes)" if n > 32 else "")


def do_reg_ls(rapi, path, as_json=False):
    data = rapi.reg_list(path)
    if as_json:
        print(json.dumps(data, indent=2, ensure_ascii=False))
        return
    print(reg_display(path))
    for k in sorted(data["keys"], key=str.lower):
        print(f"  {k}\\")
    width = max([len(v["name"] or "(default)") for v in data["values"]] + [0])
    for v in sorted(data["values"], key=lambda v: v["name"].lower()):
        print(f"  {v['name'] or '(default)':<{width}}  {v['type']:<13}  {fmt_reg_value(v)}")
    status(f"{len(data['keys'])} subkey(s), {len(data['values'])} value(s)")


def do_reg_tree(rapi, path, depth, indent=""):
    """Print the key hierarchy under PATH (keys only, with value counts)."""
    if not indent:
        print(reg_display(path))
    try:
        keys = sorted(rapi.reg_list(path)["keys"], key=str.lower)
    except (RapiError, ValueError) as exc:
        print(f"{indent}  [could not read: {exc}]")
        return
    for k in keys:
        sub = path.rstrip("\\") + "\\" + k
        try:
            n = len(rapi.reg_list(sub)["values"])
            print(f"{indent}  {k}\\" + (f"  ({n} value{'s' if n != 1 else ''})" if n else ""))
        except (RapiError, ValueError):
            print(f"{indent}  {k}\\  [could not read]")
            continue
        if depth > 1:
            do_reg_tree(rapi, sub, depth - 1, indent + "  ")


def do_reg_get(rapi, path, name, as_json=False):
    v = rapi.reg_get(path, _value_name(name))
    if as_json:
        print(json.dumps(v, indent=2, ensure_ascii=False))
    else:
        print(f"{v['type']}  {fmt_reg_value(v)}")


def do_reg_find(rapi, text, roots, depth):
    needle = text.lower()
    hits = scanned = 0

    def walk(path, level):
        nonlocal hits, scanned
        try:
            data = rapi.reg_list(path)
        except (RapiError, ValueError):
            return
        scanned += 1
        for v in data["values"]:
            shown = fmt_reg_value(v)
            if needle in (v["name"] or "").lower() or needle in shown.lower():
                hits += 1
                print(f"{reg_display(path)}  [{v['name'] or '(default)'}]  {v['type']}  {shown}")
        for k in data["keys"]:
            sub = path.rstrip("\\") + "\\" + k
            if needle in k.lower():
                hits += 1
                print(f"{reg_display(sub)}\\")
            if level < depth:
                walk(sub, level + 1)

    for root in roots:
        walk(root, 1)
    status(f"{hits} match(es) in {scanned} key(s)")


def _reg_export_line(v: dict) -> str:
    name = "@" if not v["name"] else json.dumps(v["name"], ensure_ascii=False)
    t, val = v["type"], v["value"]
    if t == "REG_SZ":
        return f"{name}={json.dumps(val, ensure_ascii=False)}"
    if t == "REG_DWORD":
        return f"{name}=dword:{val:08x}"
    tag = {"REG_EXPAND_SZ": "hex(2)", "REG_MULTI_SZ": "hex(7)", "REG_BINARY": "hex"}.get(t, "hex(0)")
    raw = encode_reg_value(REG_TYPE_IDS[t], val) if t in REG_TYPE_IDS and t != "REG_BINARY" else bytes.fromhex(val)
    return f"{name}={tag}:" + ",".join(f"{b:02x}" for b in raw)


def do_reg_export(rapi, path, depth, out=None):
    lines = ["Windows Registry Editor Version 5.00", ""]

    def walk(p, level):
        try:
            data = rapi.reg_list(p)
        except (RapiError, ValueError) as exc:
            lines.append(f"; [{reg_display(p)}] could not be read: {exc}")
            lines.append("")
            return
        lines.append(f"[{reg_display(p)}]")
        lines.extend(_reg_export_line(v) for v in data["values"])
        lines.append("")
        if level < depth:
            for k in data["keys"]:
                walk(p.rstrip("\\") + "\\" + k, level + 1)

    walk(path, 1)
    text = "\r\n".join(lines) + "\r\n"
    if out:
        with open(out, "w", encoding="utf-16") as fh:
            fh.write(text)
        status(f"exported {reg_display(path)} -> {out}")
    else:
        sys.stdout.write(text.replace("\r\n", "\n"))


def do_reg_set(rapi, path, name, type_name, values):
    t = type_name.upper()
    if not t.startswith("REG_"):
        t = "REG_" + t
    if t != "REG_MULTI_SZ" and len(values) != 1:
        raise ValueError(f"{t} takes exactly one value")
    value = values if t == "REG_MULTI_SZ" else values[0]
    name = _value_name(name)
    try:
        old = rapi.reg_get(path, name)
        status(f"old: {old['type']}  {fmt_reg_value(old)}")
    except RapiError:
        status("old: (value did not exist)")
    rapi.reg_set(path, name, t, value)
    new = rapi.reg_get(path, name)
    status(f"new: {new['type']}  {fmt_reg_value(new)}")


def do_reg(args, rapi) -> int:
    c = args.reg_cmd
    if isinstance(getattr(args, "key", None), str):
        args.key = reg_path(args.key)
    elif getattr(args, "key", None):
        args.key = [reg_path(k) for k in args.key]
    if c == "ls":
        do_reg_ls(rapi, args.key, args.json)
    elif c == "tree":
        do_reg_tree(rapi, args.key, args.depth)
    elif c == "get":
        if args.name is None:
            do_reg_ls(rapi, args.key, args.json)
        else:
            do_reg_get(rapi, args.key, args.name, args.json)
    elif c == "find":
        do_reg_find(rapi, args.text, args.key or ["HKLM", "HKCU"], args.depth)
    elif c == "export":
        do_reg_export(rapi, args.key, args.depth, args.output)
    elif c == "set":
        do_reg_set(rapi, args.key, args.name, args.type, args.value)
    elif c == "rm":
        rapi.reg_delete_value(args.key, _value_name(args.name))
        status(f"deleted value [{args.name}] of {reg_display(args.key)}")
    elif c == "rmkey":
        rapi.reg_delete_key(args.key)
        status(f"deleted key {reg_display(args.key)}")
    if c == "flush" or (c in REG_WRITE_COMMANDS and not args.no_flush):
        do_reg_flush(rapi)
    elif c in REG_WRITE_COMMANDS:
        status("not flushed: this change is lost at the next restart unless you run 'tdlink --allow-write reg flush'")
    return 0


def do_reg_flush(rapi):
    status("flushing the registry to storage ...")
    res = rapi.reg_flush()
    status("registry saved: changes will survive a restart")
    if res.get("hkcu"):
        status(f"note: HKEY_CURRENT_USER could not be flushed (error {res['hkcu']}); HKLM was saved")


# --------------------------------------------------------------------------- shell
def _first(arg: str):
    """First shell-style argument (handles quoted paths with spaces), or None."""
    try:
        parts = shlex.split(arg)
    except ValueError:
        parts = [arg.strip()]
    return parts[0] if parts else None


class Shell(cmd.Cmd):
    def __init__(self, sess, rapi):
        super().__init__()
        self.intro = ("tdlink shell (WRITES ENABLED). " if rapi.allow_write else "tdlink shell (read-only). ") + \
            "Type 'help' for commands, 'exit' to quit."
        self.sess, self.rapi, self.cwd = sess, rapi, "\\"
        self._update_prompt()

    def _update_prompt(self):
        self.prompt = f"{self.sess.info.name or 'device'}:{self.cwd}> "

    def _run(self, fn, *a):
        try:
            fn(*a)
        except (RapiError, OSError, ValueError) as exc:
            print(f"error: {exc}")

    def do_ls(self, arg):
        """ls [PATH]  - list a folder"""
        self._run(do_ls, self.rapi, devpath(_first(arg), self.cwd))

    def do_cd(self, arg):
        """cd PATH  - change folder"""
        target = devpath(_first(arg) or "\\", self.cwd)
        attrs = self.rapi.get_attributes(target) if target != "\\" else ATTR_DIRECTORY
        if attrs is None or not attrs & ATTR_DIRECTORY:
            print(f"error: {target} is not a folder")
            return
        self.cwd = target
        self._update_prompt()

    def do_pwd(self, _arg):
        """pwd  - show current folder"""
        print(self.cwd)

    def do_tree(self, arg):
        """tree [PATH] [DEPTH]  - show a folder tree (default depth 3)"""
        a = shlex.split(arg)
        path = devpath(a[0] if a else None, self.cwd)
        self._run(do_tree, self.rapi, path, int(a[1]) if len(a) > 1 else 3)

    def do_get(self, arg):
        """get REMOTE [LOCAL]  - copy one file to this computer"""
        a = shlex.split(arg)
        if not a:
            print("usage: get REMOTE [LOCAL]")
            return
        self._run(do_get, self.rapi, devpath(a[0], self.cwd), a[1] if len(a) > 1 else None)

    def do_pull(self, arg):
        """pull REMOTE_FOLDER [LOCAL_FOLDER]  - copy a folder recursively"""
        a = shlex.split(arg)
        if not a:
            print("usage: pull REMOTE_FOLDER [LOCAL_FOLDER]")
            return
        remote = devpath(a[0], self.cwd)
        local = a[1] if len(a) > 1 else (remote.strip("\\").split("\\")[-1] or "device_root")
        self._run(do_pull, self.rapi, remote, local)

    def do_info(self, _arg):
        """info  - show device information"""
        self._run(do_info, self.sess, self.rapi)

    def do_put(self, arg):
        """put LOCAL [REMOTE]  - upload a file (needs --allow-write)"""
        a = shlex.split(arg)
        if not a:
            print("usage: put LOCAL [REMOTE]")
            return
        dest = a[1] if len(a) > 1 else None
        self._run(do_put, self.rapi, a[0], devpath(dest, self.cwd), True,
                  dest is None or dest.endswith(("/", "\\")))

    def do_push(self, arg):
        """push LOCAL_FOLDER [REMOTE_FOLDER]  - upload a folder recursively (needs --allow-write)"""
        a = shlex.split(arg)
        if not a:
            print("usage: push LOCAL_FOLDER [REMOTE_FOLDER]")
            return
        remote = devpath(a[1] if len(a) > 1 else os.path.basename(os.path.abspath(a[0])), self.cwd)
        self._run(do_push, self.rapi, a[0], remote)

    def do_mkdir(self, arg):
        """mkdir PATH  - create a folder (needs --allow-write)"""
        self._run(do_mkdir, self.rapi, devpath(_first(arg), self.cwd))

    def do_rm(self, arg):
        """rm [-r] PATH  - delete a file, or a folder with -r (needs --allow-write)"""
        a = shlex.split(arg)
        rec = "-r" in a
        a = [x for x in a if x != "-r"]
        if not a:
            print("usage: rm [-r] PATH")
            return
        self._run(do_rm, self.rapi, devpath(a[0], self.cwd), rec)

    def do_mv(self, arg):
        """mv SRC DST  - move/rename on the device (needs --allow-write)"""
        a = shlex.split(arg)
        if len(a) != 2:
            print("usage: mv SRC DST")
            return
        self._run(do_mv, self.rapi, devpath(a[0], self.cwd), devpath(a[1], self.cwd))

    def do_cp(self, arg):
        """cp SRC DST  - copy a file on the device (needs --allow-write)"""
        a = shlex.split(arg)
        if len(a) != 2:
            print("usage: cp SRC DST")
            return
        self._run(do_cp, self.rapi, devpath(a[0], self.cwd), devpath(a[1], self.cwd))

    def do_attrib(self, arg):
        """attrib PATH [+r|-r|+h|-h|+s|-s|+a|-a ...]  - show/change attributes (changes need --allow-write)"""
        a = shlex.split(arg)
        if not a:
            print("usage: attrib PATH [+r -h ...]")
            return
        self._run(do_attrib, self.rapi, devpath(a[0], self.cwd), a[1:])

    def do_exit(self, _arg):
        """exit  - disconnect"""
        return True

    do_quit = do_exit
    do_EOF = do_exit


# --------------------------------------------------------------------------- main
def build_parser():
    p = argparse.ArgumentParser(
        prog="tdlink",
        description="Access a TruDefender FT/FTi (Windows CE ActiveSync over USB). Read-only unless --allow-write is given.",
    )
    p.add_argument("-v", "--verbose", action="count", default=0, help="more logging (-vv for protocol detail)")
    p.add_argument("--password", help="device password, if one is set")
    p.add_argument("--rapi", choices=["auto", "1", "2"], default="auto", help="force RAPI protocol version")
    p.add_argument("--timeout", type=float, default=45.0, help="seconds to wait for the device (default 45)")
    p.add_argument("--device", type=int, default=0, help="which device if several are attached (default 0)")
    p.add_argument("--direct", action="store_true",
                   help="connect over USB directly even if the background server is running")
    p.add_argument("--allow-write", action="store_true",
                   help="enable commands that change the instrument (put, push, mkdir, rm, mv, cp, attrib, "
                        "reg set/rm/rmkey/flush)")
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("detect", help="list attached devices (USB only, no connection)")
    s = sub.add_parser("info", help="show device, system, storage and connection details")
    s.add_argument("--json", action="store_true")
    s = sub.add_parser("ls", help="list a folder on the device")
    s.add_argument("path", nargs="?", default="\\")
    s.add_argument("--json", action="store_true")
    s = sub.add_parser("tree", help="show the folder tree")
    s.add_argument("path", nargs="?", default="\\")
    s.add_argument("--depth", type=int, default=3)
    s = sub.add_parser("get", help="copy one file from the device")
    s.add_argument("remote")
    s.add_argument("local", nargs="?")
    s = sub.add_parser("pull", help="copy a folder (recursively) from the device")
    s.add_argument("remote")
    s.add_argument("local", nargs="?")
    s.add_argument("--include-rom", action="store_true", help="also try to copy ROM modules")
    sub.add_parser("shell", help="interactive browser (ls, cd, get, pull, tree, info; put/rm/mv/... with --allow-write)")
    s = sub.add_parser("put", help="[write] upload a file to the device")
    s.add_argument("local")
    s.add_argument("remote")
    s.add_argument("--no-verify", action="store_true", help="skip reading the file back to check it")
    s = sub.add_parser("push", help="[write] upload a folder recursively")
    s.add_argument("local")
    s.add_argument("remote")
    s.add_argument("--no-verify", action="store_true")
    s = sub.add_parser("mkdir", help="[write] create a folder (and missing parents)")
    s.add_argument("path")
    s = sub.add_parser("rm", help="[write] delete a file, or a folder with -r")
    s.add_argument("path")
    s.add_argument("-r", "--recursive", action="store_true")
    s = sub.add_parser("mv", help="[write] move/rename a file or folder on the device")
    s.add_argument("src")
    s.add_argument("dst")
    s = sub.add_parser("cp", help="[write] copy a file on the device")
    s.add_argument("src")
    s.add_argument("dst")
    s.add_argument("--overwrite", action="store_true")
    s = sub.add_parser("attrib", help="show attributes, or change them with +r -r +h -h +s -s +a -a ([write])")
    s.add_argument("path")
    # REMAINDER so that removals like -r -h are taken as changes, not as options
    s.add_argument("changes", nargs=argparse.REMAINDER, help="+r -r +h -h +s -s +a -a (after the path)")

    s = sub.add_parser("reg", help="view the registry; set/rm/rmkey/flush change it ([write])")
    rs = s.add_subparsers(dest="reg_cmd", required=True)
    r = rs.add_parser("ls", help="list a key's subkeys and values")
    r.add_argument("key", help="e.g. HKLM/Software (HKLM, HKCU, HKCR, HKU)")
    r.add_argument("--json", action="store_true")
    r = rs.add_parser("tree", help="list all keys under a key, as a tree")
    r.add_argument("key", nargs="?", default="HKLM")
    r.add_argument("--depth", type=int, default=3, help="levels to show (default 3)")
    r = rs.add_parser("get", help="show one value (or all values if NAME is omitted)")
    r.add_argument("key")
    r.add_argument("name", nargs="?", help="value name; @ for the default value")
    r.add_argument("--json", action="store_true")
    r = rs.add_parser("find", help="search key names, value names and values (case-insensitive)")
    r.add_argument("text")
    r.add_argument("key", nargs="*", help="where to search (default: HKLM and HKCU)")
    r.add_argument("--depth", type=int, default=12)
    r = rs.add_parser("export", help="write a key (and subkeys) in .reg format, e.g. as a backup")
    r.add_argument("key")
    r.add_argument("-o", "--output", help="file to write (UTF-16 .reg); default: print")
    r.add_argument("--depth", type=int, default=50)
    r = rs.add_parser("set", help="[write] create or change a value (creates the key if needed)")
    r.add_argument("key")
    r.add_argument("name", help="value name; @ for the default value")
    r.add_argument("type", help="sz, expand_sz, dword, multi_sz or binary")
    r.add_argument("value", nargs="+", help="dword: number (0x.. ok); binary: hex; multi_sz: several")
    r = rs.add_parser("rm", help="[write] delete a value")
    r.add_argument("key")
    r.add_argument("name")
    r = rs.add_parser("rmkey", help="[write] delete a key and everything under it")
    r.add_argument("key")
    for name in ("set", "rm", "rmkey"):
        rs.choices[name].add_argument("--no-flush", action="store_true",
                                      help="don't save the registry to storage afterwards (change is lost at restart)")
    rs.add_parser("flush", help="[write] save the registry to storage so changes survive a restart")

    s = sub.add_parser("serve", help="start the background server (keeps the connection open; enables mount)")
    s.add_argument("--port", type=int, default=None, help=f"local port (default {DEFAULT_PORT})")
    s.add_argument("--dav-password", help="require this password (user 'tdlink') for the mounted drive")
    s.add_argument("--foreground", action="store_true", help="run in this terminal instead of the background")
    sub.add_parser("status", help="show whether the background server is running and connected")
    sub.add_parser("stop", help="stop the background server (unmounts first)")
    s = sub.add_parser("mount", help="mount the instrument as a drive; stays running until Ctrl+C, which unmounts")
    s.add_argument("--mountpoint", help="mount at this folder (macOS/Windows drive letter) instead of the default")
    s.add_argument("--port", type=int, default=None)
    s.add_argument("--dav-password", help="require this password for the mounted drive")
    sub.add_parser("unmount", help="unmount the drive")
    return p


def _wait_connected(client, timeout: float) -> dict:
    st = client.status()
    deadline = time.time() + timeout
    told = False
    while st.get("state") != "connected" and time.time() < deadline:
        if not told:
            status("Waiting for the instrument to connect (it must be on and plugged in)...")
            told = True
        time.sleep(1.0)
        st = client.status()
    return st


def _describe_status(st):
    dev = st.get("device")
    print(f"server      running (pid {st.get('pid')}), http://127.0.0.1:{st.get('port')}")
    print(f"writes      {'ENABLED' if st.get('allow_write') else 'disabled (read-only)'}")
    if dev:
        since = time.strftime("%H:%M:%S", time.localtime(st["connected_since"])) if st.get("connected_since") else "?"
        print(f"instrument  {st['state']}: {dev['name']} ({dev['model']}), Windows CE "
              f"{dev['os_major']}.{dev['os_minor']}, since {since}")
    else:
        print(f"instrument  {st['state']}" + (f" ({st['last_error']})" if st.get("last_error") else ""))
    where = find_mount(st["port"])
    print(f"drive       {'mounted at ' + where if where else 'not mounted'} ({st.get('dav_url')})")


def server_command(args) -> int:
    client = find_server()
    if args.command == "serve":
        if client:
            status(f"A tdlink server is already running on port {client.port}.")
            return 0
        port = args.port or DEFAULT_PORT
        if args.foreground:
            if not logging.getLogger().isEnabledFor(logging.INFO):
                logging.getLogger().setLevel(logging.INFO)
            serve(port, args.allow_write, args.dav_password, args.password, args.rapi, args.device, args.timeout)
            return 0
        client = start_server(args.allow_write, port, args.dav_password, args.password, args.rapi, args.device,
                              args.timeout)
        status(f"Server started on http://127.0.0.1:{client.port} (writes "
               f"{'ENABLED' if args.allow_write else 'disabled'}); log: {LOG_FILE}")
        st = _wait_connected(client, 90)
        if st.get("state") == "connected":
            status(f"Connected: {st['device']['name']} ({st['device']['model']}). "
                   "tdlink commands now use this connection.")
        else:
            status("Not connected yet; the server keeps trying whenever the instrument appears on USB.")
        return 0
    if args.command == "status":
        if not client:
            print("server      not running")
            return 1
        _describe_status(client.status())
        return 0
    if args.command == "stop":
        if not client:
            status("No tdlink server is running.")
            return 0
        try:
            where = unmount(client.port)
            if where:
                status(f"Unmounted {where}")
        except RuntimeError as exc:
            status(f"warning: {exc}")
        pid = client.state.get("pid")
        client.shutdown()
        if wait_until_gone(pid):
            status("Server stopped.")
        else:
            status("Server is still shutting down; give it a few seconds before using USB directly.")
        return 0
    if args.command == "mount":
        return mount_foreground(args, client)
    if args.command == "unmount":
        if not client:
            status("No tdlink server is running.")
            return 0
        where = unmount(client.port)
        status(f"Unmounted {where}" if where else "Not mounted.")
        return 0
    return 2


def mount_foreground(args, client) -> int:
    """Mount the drive and stay running; Ctrl+C (or SIGTERM) unmounts and exits.

    Uses a running `tdlink serve` if there is one (and leaves it running afterwards);
    otherwise runs the connection server inside this command and stops it on exit.
    """
    if client and args.allow_write and not client.state.get("allow_write"):
        status("error: the running server is read-only. Run 'tdlink stop', then 'tdlink --allow-write mount'.")
        return 2
    if client and find_mount(client.port):
        status(f"Already mounted at {find_mount(client.port)} by another tdlink command.")
        return 0
    own = None
    if client is None:
        own = InProcessServer(args.port or DEFAULT_PORT, args.allow_write, args.dav_password, args.password,
                              args.rapi, args.device, args.timeout)
        client = ServerClient(read_state())
    else:
        status(f"Using the running tdlink server (port {client.port}); it stays running after unmount.")

    def _on_term(_sig, _frm):
        raise KeyboardInterrupt
    old_term = None
    if hasattr(signal, "SIGTERM"):
        try:
            old_term = signal.signal(signal.SIGTERM, _on_term)
        except ValueError:
            pass
    mounted = False
    try:
        st = _wait_connected(client, 90)
        if st.get("state") != "connected":
            status("error: the instrument did not connect; check it is on and plugged in, then retry.")
            return 1
        where = mount(client.port, args.mountpoint)
        mounted = True
        mode = "read-write" if st.get("allow_write") else "read-only"
        status(f"Mounted {st['device']['name']} ({mode}) at {where}  [{dav_url(client.port)}]")
        status("Press Ctrl+C to unmount and exit.")
        while True:
            time.sleep(2)
            if own is not None and not own.alive():
                status("The server was stopped; unmounting.")
                break
            if own is None and find_server() is None:
                status("The tdlink server was stopped; unmounting.")
                break
            if find_mount(client.port) is None:
                status("The drive was unmounted elsewhere; exiting.")
                mounted = False
                break
    except KeyboardInterrupt:
        print(file=sys.stderr)
    finally:
        if mounted:
            try:
                where = unmount(client.port)
                if where:
                    status(f"Unmounted {where}")
            except RuntimeError as exc:
                status(f"warning: {exc}")
        if own is not None:
            own.stop()
            status("Connection to the instrument closed.")
        if old_term is not None:
            signal.signal(signal.SIGTERM, old_term)
    return 0


def run_command(args, sess, rapi) -> int:
    if args.command == "info":
        do_info(sess, rapi, args.json, args.device)
    elif args.command == "ls":
        do_ls(rapi, devpath(args.path), args.json)
    elif args.command == "tree":
        do_tree(rapi, devpath(args.path), args.depth)
    elif args.command == "get":
        do_get(rapi, devpath(args.remote), args.local)
    elif args.command == "pull":
        remote = devpath(args.remote)
        local = args.local or (remote.strip("\\").split("\\")[-1] or "device_root")
        return 1 if do_pull(rapi, remote, local, args.include_rom) else 0
    elif args.command == "put":
        do_put(rapi, args.local, devpath(args.remote), not args.no_verify, args.remote.endswith(("/", "\\")))
    elif args.command == "push":
        return 1 if do_push(rapi, args.local, devpath(args.remote), not args.no_verify) else 0
    elif args.command == "mkdir":
        do_mkdir(rapi, devpath(args.path))
    elif args.command == "rm":
        do_rm(rapi, devpath(args.path), args.recursive)
    elif args.command == "mv":
        do_mv(rapi, devpath(args.src), devpath(args.dst))
    elif args.command == "cp":
        do_cp(rapi, devpath(args.src), devpath(args.dst), args.overwrite)
    elif args.command == "attrib":
        do_attrib(rapi, devpath(args.path), args.changes)
    elif args.command == "reg":
        return do_reg(args, rapi)
    elif args.command == "shell":
        Shell(sess, rapi).cmdloop()
    return 0


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    level = logging.WARNING if args.verbose == 0 else logging.INFO if args.verbose == 1 else logging.DEBUG
    logging.basicConfig(level=level, format="%(asctime)s %(name)s: %(message)s", datefmt="%H:%M:%S")

    if args.command == "detect":
        devs = find_devices()
        if not devs:
            print("No Windows CE USB-sync device found.")
            return 1
        for i, d in enumerate(devs):
            print(f"[{i}] " + ", ".join(f"{k}={v}" for k, v in describe(d).items()))
        return 0

    needs_write = (args.command in WRITE_COMMANDS and not (args.command == "attrib" and not args.changes)) or \
        (args.command == "reg" and args.reg_cmd in REG_WRITE_COMMANDS)
    if needs_write and not args.allow_write:
        status(f"error: '{args.command}' changes the instrument; re-run with --allow-write")
        return 2
    if args.allow_write and args.command not in ("status", "stop", "unmount"):
        status("WARNING: writes enabled - changes to the instrument's files cannot be undone by tdlink.")

    server = None
    try:
        if args.command in SERVER_COMMANDS:
            return server_command(args)
        server = None if args.direct else find_server()
        if server is not None:
            if needs_write and not server.state.get("allow_write"):
                status("error: the running tdlink server is read-only. Run 'tdlink stop', then start it again "
                       "with 'tdlink --allow-write serve' (or mount).")
                return 2
            status(f"Using the running tdlink server (port {server.port})")
            sess = RemoteSession(server)
        else:
            status("Connecting to device (USB -> PPP -> ActiveSync)...")
            sess = Session(password=args.password, rapi_version=args.rapi, timeout=args.timeout,
                           device_index=args.device, allow_write=args.allow_write, on_wait=status)
            sess.open()
        try:
            rapi = sess.rapi()
            status(f"Connected: {sess.info.name or '?'} ({sess.info.model or sess.info.platform}), "
                   f"Windows CE {sess.info.os_major}.{sess.info.os_minor}")
            return run_command(args, sess, rapi)
        finally:
            sess.close()
    except PasswordRequired as exc:
        status(f"error: {exc}")
        return 2
    except KeyboardInterrupt:
        status("interrupted")
        return 130
    except (RuntimeError, OSError, TimeoutError, ValueError) as exc:
        status(f"error: {exc}")
        try:
            gone = not find_devices()
        except RuntimeError:
            gone = False
        if gone:
            status("The instrument is no longer on USB: it probably powered off or went to sleep. "
                   "Wake it (or plug in its charger) and try again.")
        elif server is None and args.direct and find_server() is not None:
            status("A tdlink server is running and holds the USB connection; drop --direct, or run 'tdlink stop'.")
        elif args.verbose == 0:
            status("(run with -v or -vv for details)")
        return 1
