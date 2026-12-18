"""Background connection server.

`tdlink serve` keeps one ActiveSync connection to the instrument open and serves it
over HTTP on 127.0.0.1 only:

* /api/...    JSON API used by the tdlink CLI (needs the token from the state file)
* /tdlink/... WebDAV, so the instrument can be mounted as a drive (see webdav.py)

All device access goes through one lock, because RAPI is strictly
request/response.  If the instrument powers off or drops off USB, the server
notices and reconnects when it comes back.
"""

from __future__ import annotations

import base64
import hmac
import http.server
import json
import logging
import os
import secrets
import signal
import threading
import time
import urllib.parse
from pathlib import Path

import usb.core

from . import __version__
from .rapi import RapiError
from .session import Session
from .usblink import find_devices
from .webdav import DAV_PREFIX, DavMixin

log = logging.getLogger("tdlink.server")

DEFAULT_PORT = 7990
STATE_DIR = Path(os.environ.get("TDLINK_HOME") or Path.home() / ".tdlink")
STATE_FILE = STATE_DIR / "server.json"
LOG_FILE = STATE_DIR / "server.log"
MAX_UPLOAD = 512 * 1024 * 1024
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "[::1]"}


class NotConnected(ConnectionError):
    pass


def is_link_failure(exc: BaseException) -> bool:
    if isinstance(exc, RapiError):
        return False
    return isinstance(exc, (ConnectionError, TimeoutError, usb.core.USBError))


# --------------------------------------------------------------------------- device manager
class DeviceManager:
    """Owns the Session and serialises every RAPI call."""

    LIST_TTL = 3.0
    REAPPEAR_WAIT = 15.0  # seconds to wait for the instrument to come back on USB

    def __init__(self, allow_write=False, password=None, rapi_version="auto", device_index=0, timeout=45.0):
        self.allow_write = allow_write
        self._session_args = dict(password=password, rapi_version=rapi_version, timeout=timeout,
                                  device_index=device_index, allow_write=allow_write)
        self.lock = threading.RLock()
        self.session: Session | None = None
        self.rapi = None
        self.state = "disconnected"
        self.last_error: str | None = None
        self.connected_since: float | None = None
        self.last_used = 0.0
        self._next_attempt = 0.0
        self._stop = threading.Event()
        self._cache: dict[str, tuple[float, list]] = {}

    # -- lifecycle -------------------------------------------------------------
    def start(self):
        threading.Thread(target=self._monitor, name="device-monitor", daemon=True).start()

    def stop(self):
        self._stop.set()
        with self.lock:
            self._drop("server stopping")

    def _connect(self):
        self.state = "connecting"
        log.info("connecting to the instrument...")
        sess = Session(**self._session_args)
        try:
            sess.open()
            rapi = sess.rapi()
        except BaseException as exc:
            sess.close()
            self.state = "disconnected"
            self.last_error = str(exc)
            self._next_attempt = time.time() + 10
            log.warning("connection failed: %s", exc)
            raise NotConnected(f"could not connect to the instrument: {exc}") from exc
        self.session, self.rapi = sess, rapi
        self.state = "connected"
        self.connected_since = time.time()
        self.last_used = time.time()
        self.last_error = None
        log.info("connected to '%s' (%s)", sess.info.name, sess.info.model)

    def _drop(self, why: str):
        if self.session is not None:
            if why == "server stopping":
                log.info("closing the connection to the instrument")
            else:
                log.warning("connection lost: %s", why)
            try:
                self.session.close()
            except Exception:  # noqa: BLE001
                pass
        self.session = self.rapi = None
        self.connected_since = None
        self.state = "disconnected"
        self.last_error = why
        self._cache.clear()

    def _ensure(self):
        if self.rapi is not None and not self.session.alive:
            self._drop("lost the USB link to the instrument")
        if self.rapi is not None:
            return
        # The instrument sometimes drops off USB for a few seconds and comes straight back:
        # give it a moment before reporting it gone.
        deadline = time.time() + self.REAPPEAR_WAIT
        while not find_devices():
            if time.time() >= deadline:
                raise NotConnected("the instrument is not on USB (powered off or asleep?)")
            time.sleep(1.0)
        self._connect()

    def _monitor(self):
        while not self._stop.wait(3):
            if not self.lock.acquire(blocking=False):
                continue
            try:
                if self.rapi is None:
                    if time.time() >= self._next_attempt and find_devices():
                        try:
                            self._connect()
                        except NotConnected:
                            pass
                elif not self.session.alive:
                    self._drop("lost the USB link to the instrument")
                elif time.time() - self.last_used > 20:
                    try:
                        self.rapi.get_attributes("\\")
                        self.last_used = time.time()
                    except Exception as exc:  # noqa: BLE001
                        if is_link_failure(exc):
                            self._drop(str(exc) or type(exc).__name__)
            except Exception:  # noqa: BLE001
                log.exception("monitor error")
            finally:
                self.lock.release()

    # -- access ----------------------------------------------------------------
    def run(self, fn, retry: bool = True):
        """Run fn(rapi) under the lock; reconnect once on link failure if retry is allowed."""
        with self.lock:
            for attempt in (1, 2):
                self._ensure()
                try:
                    result = fn(self.rapi)
                    self.last_used = time.time()
                    return result
                except Exception as exc:
                    if is_link_failure(exc):
                        self._drop(str(exc) or type(exc).__name__)
                        if retry and attempt == 1:
                            continue
                    raise

    def write(self, fn):
        """Run a modifying call (never retried) and invalidate cached listings."""
        try:
            return self.run(fn, retry=False)
        finally:
            self._cache.clear()

    def stream(self, path: str, offset: int = 0, length: int | None = None):
        """Generator yielding file data while holding the device lock."""
        with self.lock:
            self._ensure()
            try:
                for chunk in self.rapi.read_range(path, offset, length):
                    self.last_used = time.time()
                    yield chunk
            except Exception as exc:
                if is_link_failure(exc):
                    self._drop(str(exc) or type(exc).__name__)
                raise

    def list_dir(self, path: str):
        key = path.lower().rstrip("\\") or "\\"
        hit = self._cache.get(key)
        if hit and time.time() - hit[0] < self.LIST_TTL:
            return hit[1]
        entries = self.run(lambda r: r.list_dir(path))
        self._cache[key] = (time.time(), entries)
        return entries

    def stat(self, path: str):
        path = path.rstrip("\\")
        if not path:
            return self.run(lambda r: r.stat("\\"))
        parent, _, name = path.rpartition("\\")
        hit = self._cache.get(parent.lower() or "\\")
        if hit and time.time() - hit[0] < self.LIST_TTL:
            for e in hit[1]:
                if e.name.lower() == name.lower():
                    return e
            return None
        return self.run(lambda r: r.stat(path))

    def status(self) -> dict:
        info = None
        if self.session is not None and self.session.info is not None:
            i = self.session.info
            info = {"name": i.name, "model": i.model, "platform": i.platform, "os_major": i.os_major,
                    "os_minor": i.os_minor, "build": i.build, "cpu_type": i.cpu_type, "protocol": i.protocol,
                    "rapi_v2": bool(self.rapi and self.rapi.v2)}
        return {"state": self.state, "device": info, "allow_write": self.allow_write,
                "last_error": self.last_error, "connected_since": self.connected_since}


# --------------------------------------------------------------------------- API
API_READ = {
    "list_dir": lambda r, path: [e.to_dict() for e in r.list_dir(path)],
    "get_attributes": lambda r, path: r.get_attributes(path),
    "get_version": lambda r: r.get_version(),
    "get_power_status": lambda r: r.get_power_status(),
    "get_store_information": lambda r: r.get_store_information(),
    "get_memory_division": lambda r: r.get_memory_division(),
    "reg_list": lambda r, path: r.reg_list(path),
    "reg_get": lambda r, path, name: r.reg_get(path, name),
    "disk_free": lambda r, path: r.disk_free(path),
}
API_WRITE = {
    "delete_file": lambda r, path: r.delete_file(path),
    "create_directory": lambda r, path: r.create_directory(path),
    "remove_directory": lambda r, path: r.remove_directory(path),
    "move_file": lambda r, src, dst: r.move_file(src, dst),
    "copy_file": lambda r, src, dst, overwrite=False: r.copy_file(src, dst, overwrite),
    "set_attributes": lambda r, path, attributes: r.set_attributes(path, attributes),
    "reg_set": lambda r, path, name, type_name, value: r.reg_set(path, name, type_name, value),
    "reg_delete_value": lambda r, path, name: r.reg_delete_value(path, name),
    "reg_delete_key": lambda r, path: r.reg_delete_key(path),
    "reg_flush": lambda r: r.reg_flush(),
}


def error_payload(exc: BaseException) -> dict:
    if isinstance(exc, NotConnected):
        kind = "NotConnected"
    elif isinstance(exc, RapiError):
        kind = "RapiError"
    elif isinstance(exc, PermissionError):
        kind = "PermissionError"
    elif isinstance(exc, (ValueError, KeyError, TypeError)):
        kind = "BadRequest"
    else:
        kind = type(exc).__name__
    return {"error": {"type": kind, "message": str(exc), "code": getattr(exc, "code", 0) or 0}}


class Handler(DavMixin, http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = f"tdlink/{__version__}"

    # -- plumbing ----------------------------------------------------------------
    @property
    def manager(self) -> DeviceManager:
        return self.server.manager

    def log_message(self, fmt, *args):
        log.debug("%s %s", self.address_string(), fmt % args)

    def read_body(self) -> bytes:
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            out = bytearray()
            while True:
                line = self.rfile.readline(65537)
                size = int(line.split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    while self.rfile.readline(65537) not in (b"\r\n", b"\n", b""):
                        pass
                    break
                if len(out) + size > MAX_UPLOAD:
                    raise ValueError("upload too large")
                out += self.rfile.read(size)
                self.rfile.readline(65537)
            return bytes(out)
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_UPLOAD:
            raise ValueError("upload too large")
        return self.rfile.read(n) if n else b""

    def send_bytes(self, status: int, body: bytes = b"", ctype: str | None = None, headers: dict | None = None,
                   head_only: bool = False):
        self.send_response(status)
        if ctype:
            self.send_header("Content-Type", ctype)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body and not head_only:
            self.wfile.write(body)

    def send_json(self, obj, status: int = 200):
        self.send_bytes(status, json.dumps(obj).encode(), "application/json")

    def send_stream(self, status: int, gen, headers: dict | None = None, length: int | None = None):
        """Send a generator's bytes, with Content-Length if known, else chunked."""
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        if length is None:
            self.send_header("Transfer-Encoding", "chunked")
        else:
            self.send_header("Content-Length", str(length))
        self.end_headers()
        sent = 0
        try:
            for chunk in gen:
                if length is None:
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
                else:
                    chunk = chunk[: max(0, length - sent)]
                    self.wfile.write(chunk)
                sent += len(chunk)
            if length is None:
                self.wfile.write(b"0\r\n\r\n")
            elif sent < length:
                self.close_connection = True  # file shrank; client sees a short body
        except (BrokenPipeError, ConnectionResetError):
            log.debug("client closed the connection mid-transfer")  # e.g. Finder cancelling a preview
            self.close_connection = True
        except Exception as exc:  # noqa: BLE001 - headers are gone; abort the connection
            log.warning("stream aborted: %s", exc)
            self.close_connection = True
        finally:
            close = getattr(gen, "close", None)
            if close:
                close()

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").strip().lower()
        if host.startswith("["):
            hostname = host.split("]")[0] + "]"
        else:
            hostname = host.split(":")[0]
        return hostname in ALLOWED_HOSTS

    def _route(self, method: str):
        # Reject DNS-rebinding style requests from web pages.
        if not self._host_ok():
            self.send_bytes(403, b"forbidden host\n", "text/plain")
            return
        path = urllib.parse.urlsplit(self.path).path
        try:
            if path.startswith("/api/"):
                self._api(method, path)
            elif path == "/" or path == DAV_PREFIX or path.startswith(DAV_PREFIX + "/"):
                self.dav(method)
            else:
                self.send_bytes(404, b"not found\n", "text/plain")
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True

    def do_GET(self):
        self._route("GET")

    def do_HEAD(self):
        self._route("HEAD")

    def do_POST(self):
        self._route("POST")

    def do_PUT(self):
        self._route("PUT")

    def do_DELETE(self):
        self._route("DELETE")

    def do_OPTIONS(self):
        self._route("OPTIONS")

    def do_PROPFIND(self):
        self._route("PROPFIND")

    def do_PROPPATCH(self):
        self._route("PROPPATCH")

    def do_MKCOL(self):
        self._route("MKCOL")

    def do_MOVE(self):
        self._route("MOVE")

    def do_COPY(self):
        self._route("COPY")

    def do_LOCK(self):
        self._route("LOCK")

    def do_UNLOCK(self):
        self._route("UNLOCK")

    # -- JSON API -------------------------------------------------------------------
    def _api(self, method: str, path: str):
        token = self.headers.get("X-Tdlink-Token", "")
        if not hmac.compare_digest(token, self.server.token):
            self.send_json({"error": {"type": "Unauthorized", "message": "bad or missing token"}}, 401)
            return
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query))
        try:
            if path == "/api/status" and method == "GET":
                st = self.manager.status()
                st.update(pid=os.getpid(), version=__version__, port=self.server.server_address[1],
                          dav_url=f"http://127.0.0.1:{self.server.server_address[1]}{DAV_PREFIX}/",
                          dav_auth=bool(self.server.dav_password))
                self.send_json(st)
            elif path == "/api/call" and method == "POST":
                req = json.loads(self.read_body() or b"{}")
                name, params = req.get("method"), req.get("params") or {}
                if name in API_READ:
                    result = self.manager.run(lambda r: API_READ[name](r, **params))
                elif name in API_WRITE:
                    result = self.manager.write(lambda r: API_WRITE[name](r, **params))
                elif name == "info":
                    result = self.manager.run(lambda r: None) or self.manager.status()["device"]
                else:
                    raise ValueError(f"unknown method {name!r}")
                self.send_json({"result": result})
            elif path == "/api/read" and method == "GET":
                remote = query["path"]
                offset = int(query.get("offset", 0))
                length = int(query["length"]) if "length" in query else None
                gen = self.manager.stream(remote, offset, length)
                first = next(gen, None)  # surface open errors before sending headers

                def chain():
                    if first is not None:
                        yield first
                    yield from gen
                self.send_stream(200, chain(), {"Content-Type": "application/octet-stream"})
            elif path == "/api/put" and method in ("PUT", "POST"):
                remote = query["path"]
                verify = query.get("verify", "1") != "0"
                data = self.read_body()
                n = self.manager.write(lambda r: r.put_bytes(data, remote, verify))
                self.send_json({"result": n})
            elif path == "/api/shutdown" and method == "POST":
                self.send_json({"result": "stopping"})
                threading.Thread(target=self.server.shutdown, daemon=True).start()
            else:
                self.send_json({"error": {"type": "NotFound", "message": f"{method} {path}"}}, 404)
        except Exception as exc:  # noqa: BLE001
            status = 503 if isinstance(exc, NotConnected) else 403 if isinstance(exc, PermissionError) else 400
            if not isinstance(exc, (RapiError, NotConnected, PermissionError, ValueError, KeyError)):
                log.exception("API error")
                status = 500
            self.send_json(error_payload(exc), status)

    # -- WebDAV auth ------------------------------------------------------------------
    def dav_authorized(self) -> bool:
        pw = self.server.dav_password
        if not pw:
            return True
        auth = self.headers.get("Authorization", "")
        if auth.lower().startswith("basic "):
            try:
                user, _, given = base64.b64decode(auth[6:]).decode().partition(":")
            except Exception:  # noqa: BLE001
                return False
            return hmac.compare_digest(given, pw)
        return False


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port, manager, dav_password=None):
        super().__init__(("127.0.0.1", port), Handler)
        self.manager = manager
        self.token = secrets.token_urlsafe(24)
        self.dav_password = dav_password


# --------------------------------------------------------------------------- state file
def write_state(data: dict):
    STATE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh)
    os.replace(tmp, STATE_FILE)


def read_state() -> dict | None:
    try:
        return json.loads(STATE_FILE.read_text())
    except (OSError, ValueError):
        return None


def clear_state(pid: int | None = None):
    st = read_state()
    if st is not None and (pid is None or st.get("pid") == pid):
        try:
            STATE_FILE.unlink()
        except OSError:
            pass


def _create(port, allow_write, dav_password, password, rapi_version, device_index, timeout):
    manager = DeviceManager(allow_write, password, rapi_version, device_index, timeout)
    try:
        httpd = Server(port, manager, dav_password)
    except OSError as exc:
        raise RuntimeError(f"cannot listen on 127.0.0.1:{port} ({exc}); try --port") from exc
    actual = httpd.server_address[1]
    write_state({"pid": os.getpid(), "port": actual, "token": httpd.token, "allow_write": allow_write,
                 "started": time.time(), "version": __version__})
    log.info("tdlink server %s listening on http://127.0.0.1:%d (writes %s)", __version__, actual,
             "ENABLED" if allow_write else "disabled")
    manager.start()
    return httpd, manager


def _cleanup(httpd, manager):
    httpd.server_close()
    manager.stop()
    clear_state(os.getpid())
    log.info("server stopped")


def serve(port=DEFAULT_PORT, allow_write=False, dav_password=None, password=None, rapi_version="auto",
          device_index=0, timeout=45.0):
    """Run the server in this thread until stopped (SIGTERM, Ctrl+C or the shutdown API)."""
    httpd, manager = _create(port, allow_write, dav_password, password, rapi_version, device_index, timeout)

    def _term(_sig, _frm):
        threading.Thread(target=httpd.shutdown, daemon=True).start()
    for sig in (getattr(signal, "SIGTERM", None), getattr(signal, "SIGINT", None)):
        if sig is not None:
            try:
                signal.signal(sig, _term)
            except ValueError:
                pass
    try:
        httpd.serve_forever(poll_interval=0.5)
    finally:
        _cleanup(httpd, manager)


class InProcessServer:
    """The same server, run on a background thread of the current process (used by `tdlink mount`).

    It writes the usual state file, so other tdlink commands can use it while it runs.
    """

    def __init__(self, port=DEFAULT_PORT, allow_write=False, dav_password=None, password=None,
                 rapi_version="auto", device_index=0, timeout=45.0):
        self.httpd, self.manager = _create(port, allow_write, dav_password, password, rapi_version,
                                           device_index, timeout)
        self.thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.5},
                                       name="tdlink-server", daemon=True)
        self.thread.start()
        self._stopped = False

    @property
    def port(self) -> int:
        return self.httpd.server_address[1]

    def alive(self) -> bool:
        return self.thread.is_alive()

    def stop(self):
        if self._stopped:
            return
        self._stopped = True
        self.httpd.shutdown()
        _cleanup(self.httpd, self.manager)
