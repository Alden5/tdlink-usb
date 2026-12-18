"""Client for the background server: lets CLI commands reuse its open connection."""

from __future__ import annotations

import http.client
import json
import os
import subprocess
import sys
import time
import urllib.parse

from .rapi import FileEntry, RapiError
from .server import LOG_FILE, STATE_DIR, clear_state, read_state
from .session import DeviceInfo

TIMEOUT = 300.0  # a request may wait for the instrument to reconnect


class ServerClient:
    def __init__(self, state: dict):
        self.state = state
        self.port = state["port"]
        self.token = state["token"]

    def _conn(self, timeout=TIMEOUT):
        return http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)

    def request(self, method, path, body=None, timeout=TIMEOUT):
        conn = self._conn(timeout)
        conn.request(method, path, body=body, headers={"X-Tdlink-Token": self.token,
                                                       "Host": f"127.0.0.1:{self.port}"})
        return conn, conn.getresponse()

    @staticmethod
    def _raise(payload: dict):
        err = payload.get("error") or {}
        kind, msg = err.get("type"), err.get("message", "server error")
        if kind == "RapiError":
            raise RapiError(msg, err.get("code", 0))
        if kind == "PermissionError":
            raise PermissionError(msg)
        if kind == "NotConnected":
            raise ConnectionError(msg)
        if kind == "BadRequest":
            raise ValueError(msg)
        raise RuntimeError(f"{kind}: {msg}")

    def _json(self, method, path, body=None, timeout=TIMEOUT):
        conn, resp = self.request(method, path, body, timeout)
        try:
            payload = json.loads(resp.read() or b"{}")
        finally:
            conn.close()
        if "error" in payload:
            self._raise(payload)
        return payload

    def status(self, timeout=5.0) -> dict:
        return self._json("GET", "/api/status", timeout=timeout)

    def call(self, method: str, **params):
        return self._json("POST", "/api/call", json.dumps({"method": method, "params": params}).encode())["result"]

    def shutdown(self):
        self._json("POST", "/api/shutdown", timeout=10)


def pid_alive(pid) -> bool:
    if not pid:
        return False
    if os.name == "nt":
        return True  # no cheap check; callers fall back to timeouts
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def find_server() -> ServerClient | None:
    """Return a client for a running server, or None (and tidy a stale state file)."""
    st = read_state()
    if not st:
        return None
    client = ServerClient(st)
    try:
        client.status()
        return client
    except (OSError, ValueError, RuntimeError):
        if not pid_alive(st.get("pid")):  # a server that is still shutting down keeps its state file
            clear_state(st.get("pid"))
        return None


def wait_until_gone(pid, timeout: float = 15.0) -> bool:
    """Wait for a stopping server to release the USB device and exit."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        st = read_state()
        if (st is None or st.get("pid") != pid) and not (os.name != "nt" and pid_alive(pid)):
            return True
        time.sleep(0.2)
    return False


def start_server(allow_write=False, port=None, dav_password=None, password=None, rapi_version="auto",
                 device_index=0, timeout=45.0, wait=10.0) -> ServerClient:
    """Start `tdlink serve --foreground` as a detached background process."""
    cmd = [sys.executable, "-m", "tdlink", "--rapi", rapi_version, "--device", str(device_index),
           "--timeout", str(timeout)]
    if password:
        cmd += ["--password", password]
    if allow_write:
        cmd += ["--allow-write"]
    cmd += ["serve", "--foreground"]
    if port:
        cmd += ["--port", str(port)]
    if dav_password:
        cmd += ["--dav-password", dav_password]
    STATE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    logf = open(LOG_FILE, "ab")
    kwargs = dict(stdin=subprocess.DEVNULL, stdout=logf, stderr=logf, close_fds=True)
    if os.name == "nt":
        kwargs["creationflags"] = 0x00000008 | 0x00000200  # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
    proc = subprocess.Popen(cmd, **kwargs)
    logf.close()
    deadline = time.time() + wait
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"server exited immediately; see {LOG_FILE}")
        st = read_state()
        if st and st.get("pid") == proc.pid:
            client = ServerClient(st)
            try:
                client.status()
                return client
            except OSError:
                pass
        time.sleep(0.2)
    raise RuntimeError(f"server did not start within {wait:.0f} s; see {LOG_FILE}")


class RemoteRapi:
    """Same interface as rapi.Rapi (the parts the CLI uses), executed by the server."""

    def __init__(self, client: ServerClient, status: dict):
        self.client = client
        self.allow_write = bool(status.get("allow_write"))
        self.v2 = bool((status.get("device") or {}).get("rapi_v2"))

    def list_dir(self, path):
        return [FileEntry.from_dict(d) for d in self.client.call("list_dir", path=path)]

    def get_attributes(self, path):
        return self.client.call("get_attributes", path=path)

    def get_version(self):
        return self.client.call("get_version")

    def get_power_status(self):
        return self.client.call("get_power_status")

    def get_store_information(self):
        return self.client.call("get_store_information")

    def get_memory_division(self):
        return self.client.call("get_memory_division")

    def reg_list(self, path):
        return self.client.call("reg_list", path=path)

    def reg_get(self, path, name):
        return self.client.call("reg_get", path=path, name=name)

    def reg_set(self, path, name, type_name, value):
        self.client.call("reg_set", path=path, name=name, type_name=type_name, value=value)

    def reg_delete_value(self, path, name):
        self.client.call("reg_delete_value", path=path, name=name)

    def reg_delete_key(self, path):
        self.client.call("reg_delete_key", path=path)

    def reg_flush(self):
        return self.client.call("reg_flush")

    def disk_free(self, path):
        return self.client.call("disk_free", path=path)

    def read_file(self, path, chunk=65536, progress=None):
        q = urllib.parse.urlencode({"path": path})
        conn, resp = self.client.request("GET", f"/api/read?{q}")
        try:
            if resp.status != 200:
                ServerClient._raise(json.loads(resp.read() or b"{}"))
            done = 0
            while True:
                data = resp.read(chunk)
                if not data:
                    break
                done += len(data)
                if progress:
                    progress(done)
                yield data
        except http.client.IncompleteRead as exc:
            raise ConnectionError("transfer interrupted (instrument disconnected?)") from exc
        finally:
            conn.close()

    def put_bytes(self, data, remote, verify=True, progress=None):
        q = urllib.parse.urlencode({"path": remote, "verify": "1" if verify else "0"})
        n = self.client._json("PUT", f"/api/put?{q}", data)["result"]
        if progress:
            progress(n)
        return n

    def put_file(self, local_path, remote, verify=True, progress=None):
        with open(local_path, "rb") as fh:
            return self.put_bytes(fh.read(), remote, verify, progress)

    def delete_file(self, path):
        self.client.call("delete_file", path=path)

    def create_directory(self, path):
        self.client.call("create_directory", path=path)

    def remove_directory(self, path):
        self.client.call("remove_directory", path=path)

    def move_file(self, src, dst):
        self.client.call("move_file", src=src, dst=dst)

    def copy_file(self, src, dst, overwrite=False):
        self.client.call("copy_file", src=src, dst=dst, overwrite=overwrite)

    def set_attributes(self, path, attributes):
        self.client.call("set_attributes", path=path, attributes=attributes)

    def close(self):
        pass


class RemoteSession:
    """Looks enough like session.Session for the CLI."""

    def __init__(self, client: ServerClient):
        self.client = client
        st = client.status()
        if st.get("state") != "connected":
            client.call("info")  # makes the server connect now (raises if it can't)
            st = client.status()
        d = st.get("device") or {}
        self.info = DeviceInfo(protocol=d.get("protocol", "?"), name=d.get("name", ""), model=d.get("model", ""),
                               platform=d.get("platform", ""), os_major=d.get("os_major", 0),
                               os_minor=d.get("os_minor", 0), build=d.get("build", 0),
                               cpu_type=d.get("cpu_type", 0))
        self.server_status = st

    def rapi(self):
        return RemoteRapi(self.client, self.server_status)

    def close(self):
        pass
