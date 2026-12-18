"""WebDAV view of the instrument, so it can be mounted as a drive.

Served by server.py under /tdlink/.  It is read-only (DAV class 1) unless the
server was started with --allow-write, in which case PUT/DELETE/MKCOL/MOVE/COPY
work and LOCK/UNLOCK are accepted (as no-op locks, which Finder and Windows need
before they will write).

macOS Finder litters network volumes with ._* AppleDouble files, .DS_Store and
similar; those are kept in memory here and never written to the instrument.
"""

from __future__ import annotations

import datetime as _dt
import email.utils
import html
import logging
import mimetypes
import re
import urllib.parse
import uuid
import xml.etree.ElementTree as ET

from .rapi import ATTR_DIRECTORY, RapiError, delete_tree

log = logging.getLogger("tdlink.webdav")

DAV_PREFIX = "/tdlink"
JUNK_NAMES = {
    ".ds_store", ".spotlight-v100", ".trashes", ".fseventsd", ".temporaryitems", ".hidden", ".localized",
    ".metadata_never_index", ".metadata_never_index_unless_rootfs", ".metadata_direct_scope_only",
    ".ql_disablethumbnails", ".ql_disablecache", ".volumeicon.icns", ".apdisk", ".com.apple.timemachine.donotpresent",
}


def is_junk(device_path: str) -> bool:
    name = device_path.rstrip("\\").split("\\")[-1].lower()
    return name.startswith("._") or name in JUNK_NAMES


def _http_date(dt):
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=_dt.timezone.utc)
    return email.utils.format_datetime(dt.astimezone(_dt.timezone.utc), usegmt=True)


def _x(s: str) -> str:
    return html.escape(s, quote=False)


class DavMixin:
    """Mixed into server.Handler; relies on manager, read_body, send_bytes, send_stream."""

    _junk_files: dict[str, bytes] = {}
    _junk_dirs: set[str] = set()

    # -- paths -------------------------------------------------------------------
    def _url_to_device(self, url_path: str) -> str | None:
        p = urllib.parse.unquote(urllib.parse.urlsplit(url_path).path)
        if p == DAV_PREFIX or p == DAV_PREFIX + "/":
            return "\\"
        if not p.startswith(DAV_PREFIX + "/"):
            return None
        parts = [x for x in p[len(DAV_PREFIX) + 1 :].split("/") if x not in ("", ".")]
        if ".." in parts:
            return None
        return "\\" + "\\".join(parts)

    @staticmethod
    def _href(device_path: str, is_dir: bool) -> str:
        parts = [urllib.parse.quote(x) for x in device_path.strip("\\").split("\\") if x]
        href = DAV_PREFIX + "/" + "/".join(parts)
        if is_dir and not href.endswith("/"):
            href += "/"
        return href

    @staticmethod
    def _parent(device_path: str) -> str:
        return device_path.rstrip("\\").rpartition("\\")[0] or "\\"

    # -- dispatch ----------------------------------------------------------------------
    def dav(self, method: str):
        if not self.dav_authorized():
            self.send_bytes(401, b"authentication required\n", "text/plain",
                            {"WWW-Authenticate": 'Basic realm="tdlink"'})
            return
        url_path = urllib.parse.urlsplit(self.path).path
        if url_path == "/":
            self._server_root(method)
            return
        handler = getattr(self, f"_dav_{method.lower()}", None)
        if handler is None:
            self.send_bytes(405, b"method not allowed\n", "text/plain", {"Allow": self._allow()})
            return
        path = self._url_to_device(self.path)
        if path is None:
            self.send_bytes(403, b"bad path\n", "text/plain")
            return
        try:
            handler(path)
        except PermissionError as exc:
            self.send_bytes(403, f"{exc}\n".encode(), "text/plain")
        except RapiError as exc:
            status = {2: 404, 3: 409, 5: 403, 32: 423, 80: 412, 112: 507, 145: 409, 183: 412}.get(exc.code, 500)
            self.send_bytes(status, f"{exc}\n".encode(), "text/plain")
        except ConnectionError as exc:
            self.send_bytes(503, f"{exc}\n".encode(), "text/plain", {"Retry-After": "10"})
        except ValueError as exc:
            self.send_bytes(400, f"{exc}\n".encode(), "text/plain")

    def _writable(self) -> bool:
        return self.manager.allow_write

    def _allow(self) -> str:
        m = "OPTIONS, GET, HEAD, PROPFIND"
        if self._writable():
            m += ", PUT, DELETE, MKCOL, MOVE, COPY, PROPPATCH, LOCK, UNLOCK"
        return m

    def _require_write(self):
        if not self._writable():
            raise PermissionError("the tdlink server is read-only (restart it with --allow-write)")

    # -- server root (/) : clients like Windows probe it -------------------------------
    def _server_root(self, method: str):
        if method == "OPTIONS":
            self._dav_options("\\")
        elif method == "PROPFIND":
            depth = self.headers.get("Depth", "1")
            self.read_body()
            rows = [self._row("/", "", True, None, 0, None)]
            if depth != "0":
                rows.append(self._row(DAV_PREFIX + "/", "tdlink", True, None, 0, None))
            self._multistatus(rows)
        elif method in ("GET", "HEAD"):
            body = f'<html><body><a href="{DAV_PREFIX}/">{DAV_PREFIX}/</a></body></html>'.encode()
            self.send_bytes(200, body, "text/html; charset=utf-8", head_only=method == "HEAD")
        else:
            self.send_bytes(405, b"", None, {"Allow": "OPTIONS, GET, HEAD, PROPFIND"})

    # -- read methods ---------------------------------------------------------------------
    def _dav_options(self, _path):
        self.send_bytes(200, b"", None, {"DAV": "1, 2" if self._writable() else "1", "Allow": self._allow(),
                                          "MS-Author-Via": "DAV"})

    def _row(self, href, name, is_dir, mtime, size, created, etag=None) -> str:
        props = [f"<D:displayname>{_x(name)}</D:displayname>"]
        props.append("<D:resourcetype><D:collection/></D:resourcetype>" if is_dir else "<D:resourcetype/>")
        if not is_dir:
            props.append(f"<D:getcontentlength>{size}</D:getcontentlength>")
            ctype = mimetypes.guess_type(name)[0] or "application/octet-stream"
            props.append(f"<D:getcontenttype>{_x(ctype)}</D:getcontenttype>")
        if mtime is not None:
            props.append(f"<D:getlastmodified>{_http_date(mtime)}</D:getlastmodified>")
        if created is not None:
            props.append(f"<D:creationdate>{created.strftime('%Y-%m-%dT%H:%M:%SZ')}</D:creationdate>")
        if etag:
            props.append(f"<D:getetag>{_x(etag)}</D:getetag>")
        if self._writable():
            props.append("<D:supportedlock><D:lockentry><D:lockscope><D:exclusive/></D:lockscope>"
                         "<D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock><D:lockdiscovery/>")
        return (f"<D:response><D:href>{_x(href)}</D:href><D:propstat><D:prop>{''.join(props)}</D:prop>"
                "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>")

    @staticmethod
    def _etag(e) -> str:
        ts = int(e.modified.timestamp()) if e.modified else 0
        return f'"{e.size:x}-{ts:x}"'

    def _entry_row(self, device_path, e) -> str:
        name = e.name if device_path != "\\" else "tdlink"
        return self._row(self._href(device_path, e.is_dir), name, e.is_dir, e.modified, e.size, e.created,
                         None if e.is_dir else self._etag(e))

    def _multistatus(self, rows):
        body = ('<?xml version="1.0" encoding="utf-8"?>\n<D:multistatus xmlns:D="DAV:">'
                + "".join(rows) + "</D:multistatus>").encode()
        self.send_bytes(207, body, 'application/xml; charset="utf-8"')

    def _junk_row(self, path):
        key = path.lower()
        if key in self._junk_dirs:
            return self._row(self._href(path, True), path.split("\\")[-1], True, None, 0, None)
        if key in self._junk_files:
            return self._row(self._href(path, False), path.split("\\")[-1], False, None,
                             len(self._junk_files[key]), None)
        return None

    def _dav_propfind(self, path):
        depth = self.headers.get("Depth", "infinity")
        self.read_body()  # requested props are ignored; we always return the same set
        if is_junk(path):
            row = self._junk_row(path)
            if row is None:
                self.send_bytes(404, b"", None)
            else:
                self._multistatus([row])
            return
        e = self.manager.stat(path)
        if e is None:
            self.send_bytes(404, b"", None)
            return
        rows = [self._entry_row(path, e)]
        if e.is_dir and depth != "0":
            for child in self.manager.list_dir(path):
                cpath = (path.rstrip("\\") + "\\" + child.name)
                if not is_junk(cpath):
                    rows.append(self._entry_row(cpath, child))
        self._multistatus(rows)

    _RANGE = re.compile(r"bytes=(\d*)-(\d*)$")

    def _dav_get(self, path, head_only=False):
        if is_junk(path):
            data = self._junk_files.get(path.lower())
            if data is None:
                self.send_bytes(404, b"", None)
            else:
                self.send_bytes(200, data, "application/octet-stream", head_only=head_only)
            return
        e = self.manager.stat(path)
        if e is None:
            self.send_bytes(404, b"not found\n", "text/plain")
            return
        if e.is_dir:
            items = "".join(f'<li><a href="{_x(self._href(path.rstrip(chr(92)) + chr(92) + c.name, c.is_dir))}">'
                            f'{_x(c.name)}{"/" if c.is_dir else ""}</a></li>'
                            for c in self.manager.list_dir(path) if not is_junk(c.name))
            body = f"<html><body><h3>{_x(path)}</h3><ul>{items}</ul></body></html>".encode()
            self.send_bytes(200, body, "text/html; charset=utf-8", head_only=head_only)
            return
        headers = {"Accept-Ranges": "bytes", "ETag": self._etag(e),
                   "Content-Type": mimetypes.guess_type(e.name)[0] or "application/octet-stream"}
        if e.modified:
            headers["Last-Modified"] = _http_date(e.modified)
        start, end, status = 0, e.size - 1, 200
        m = self._RANGE.match(self.headers.get("Range", "").strip())
        if m and e.size > 0 and (m.group(1) or m.group(2)):
            if m.group(1):
                start = int(m.group(1))
                end = min(int(m.group(2)), e.size - 1) if m.group(2) else e.size - 1
            else:  # suffix range: last N bytes
                start = max(0, e.size - int(m.group(2)))
            if start > end or start >= e.size:
                self.send_bytes(416, b"", None, {"Content-Range": f"bytes */{e.size}"})
                return
            status = 206
            headers["Content-Range"] = f"bytes {start}-{end}/{e.size}"
        length = max(0, end - start + 1)
        if head_only or length == 0:
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(length))
            self.end_headers()
            return
        gen = self.manager.stream(path, start, length)
        first = next(gen, b"")  # surface errors (e.g. sharing violation) before headers go out

        def chain():
            if first:
                yield first
            yield from gen
        self.send_stream(status, chain(), headers, length)

    def _dav_head(self, path):
        self._dav_get(path, head_only=True)

    # -- write methods ----------------------------------------------------------------------
    def _dav_put(self, path):
        self._require_write()
        data = self.read_body()
        if is_junk(path):
            existed = path.lower() in self._junk_files
            self._junk_files[path.lower()] = data
            self.send_bytes(204 if existed else 201, b"", None)
            return
        if path == "\\":
            raise PermissionError("cannot PUT the root")
        parent = self.manager.stat(self._parent(path))
        if parent is None or not parent.is_dir:
            self.send_bytes(409, b"parent folder does not exist\n", "text/plain")
            return
        existing = self.manager.stat(path)
        if existing is not None and existing.is_dir:
            self.send_bytes(405, b"is a folder\n", "text/plain")
            return
        self.manager.write(lambda r: r.put_bytes(data, path, verify=True))
        self.send_bytes(204 if existing else 201, b"", None)

    def _dav_delete(self, path):
        self._require_write()
        if is_junk(path):
            self._junk_files.pop(path.lower(), None)
            self._junk_dirs.discard(path.lower())
            self.send_bytes(204, b"", None)
            return
        if path == "\\":
            raise PermissionError("refusing to delete the root")
        if self.manager.stat(path) is None:
            self.send_bytes(404, b"", None)
            return
        self.manager.write(lambda r: delete_tree(r, path))
        self.send_bytes(204, b"", None)

    def _dav_mkcol(self, path):
        self._require_write()
        if self.read_body():
            self.send_bytes(415, b"", None)
            return
        if is_junk(path):
            self._junk_dirs.add(path.lower())
            self.send_bytes(201, b"", None)
            return
        if self.manager.stat(path) is not None:
            self.send_bytes(405, b"already exists\n", "text/plain")
            return
        parent = self.manager.stat(self._parent(path))
        if parent is None or not parent.is_dir:
            self.send_bytes(409, b"parent folder does not exist\n", "text/plain")
            return
        self.manager.write(lambda r: r.create_directory(path))
        self.send_bytes(201, b"", None)

    def _destination(self) -> str:
        dest = self.headers.get("Destination", "")
        dpath = self._url_to_device(urllib.parse.urlsplit(dest).path) if dest else None
        if dpath is None or dpath == "\\":
            raise ValueError("missing or invalid Destination header")
        return dpath

    def _copy_tree(self, r, src, dst):
        attrs = r.get_attributes(src)
        if attrs is not None and attrs & ATTR_DIRECTORY:
            r.create_directory(dst)
            for c in r.list_dir(src):
                self._copy_tree(r, src.rstrip("\\") + "\\" + c.name, dst.rstrip("\\") + "\\" + c.name)
        else:
            r.copy_file(src, dst, True)

    def _move_or_copy(self, path, move: bool):
        self._require_write()
        dst = self._destination()
        overwrite = self.headers.get("Overwrite", "T").upper() != "F"
        if is_junk(path) or is_junk(dst):
            if not (is_junk(path) and is_junk(dst)):
                raise PermissionError("cannot move/copy between macOS metadata and real files")
            data = self._junk_files.get(path.lower())
            if data is None:
                self.send_bytes(404, b"", None)
                return
            self._junk_files[dst.lower()] = data
            if move:
                self._junk_files.pop(path.lower(), None)
            self.send_bytes(201, b"", None)
            return
        if self.manager.stat(path) is None:
            self.send_bytes(404, b"", None)
            return
        if path.lower() == dst.lower():
            self.send_bytes(403, b"source and destination are the same\n", "text/plain")
            return
        existed = self.manager.stat(dst) is not None
        if existed and not overwrite:
            self.send_bytes(412, b"destination exists\n", "text/plain")
            return
        parent = self.manager.stat(self._parent(dst))
        if parent is None or not parent.is_dir:
            self.send_bytes(409, b"destination folder does not exist\n", "text/plain")
            return

        def op(r):
            if existed:
                delete_tree(r, dst)
            if move:
                r.move_file(path, dst)
            else:
                self._copy_tree(r, path, dst)
        self.manager.write(op)
        self.send_bytes(204 if existed else 201, b"", None)

    def _dav_move(self, path):
        self._move_or_copy(path, move=True)

    def _dav_copy(self, path):
        self._move_or_copy(path, move=False)

    def _dav_proppatch(self, path):
        self._require_write()
        body = self.read_body()
        names = []
        try:
            root = ET.fromstring(body) if body else None
            if root is not None:
                for prop in root.iter("{DAV:}prop"):
                    names.extend(child.tag for child in prop)
        except ET.ParseError:
            pass
        props = "".join(f'<ns0:{t.split("}")[-1]} xmlns:ns0="{t[1:].split("}")[0]}"/>' if t.startswith("{")
                        else f"<{t}/>" for t in names)
        rows = [f"<D:response><D:href>{_x(self._href(path, False))}</D:href><D:propstat><D:prop>{props}</D:prop>"
                "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"]
        self._multistatus(rows)  # properties are accepted but not stored

    def _dav_lock(self, path):
        self._require_write()
        self.read_body()
        token = f"opaquelocktoken:{uuid.uuid4()}"
        timeout = self.headers.get("Timeout", "Second-3600")
        body = ('<?xml version="1.0" encoding="utf-8"?>\n<D:prop xmlns:D="DAV:"><D:lockdiscovery><D:activelock>'
                "<D:locktype><D:write/></D:locktype><D:lockscope><D:exclusive/></D:lockscope>"
                f"<D:depth>{_x(self.headers.get('Depth', 'infinity'))}</D:depth>"
                f"<D:timeout>{_x(timeout)}</D:timeout><D:locktoken><D:href>{token}</D:href></D:locktoken>"
                f"<D:lockroot><D:href>{_x(self._href(path, False))}</D:href></D:lockroot>"
                "</D:activelock></D:lockdiscovery></D:prop>").encode()
        self.send_bytes(200, body, 'application/xml; charset="utf-8"', {"Lock-Token": f"<{token}>"})

    def _dav_unlock(self, _path):
        self._require_write()
        self.send_bytes(204, b"", None)
