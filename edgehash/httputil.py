"""Small stdlib HTTP helpers shared by nodes, gateway and load generator."""

from __future__ import annotations

import http.client
import json
import socket
import time
import urllib.parse
import uuid
from dataclasses import dataclass
from http.server import ThreadingHTTPServer
from typing import Any, Dict, Mapping, Optional, Tuple


class BurstThreadingHTTPServer(ThreadingHTTPServer):
    """Threaded HTTP server with a large accept backlog and daemon workers.

    The default ``request_queue_size`` of 5 causes connection resets when
    dozens of clients (load generator + smoke race + gateway fan-out) connect
    in a short burst.
    """

    daemon_threads = True
    request_queue_size = 256
    allow_reuse_address = True


def now_ms() -> int:
    return int(time.time() * 1000)


def iso_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z"


def new_request_id(prefix: str = "req") -> str:
    return f"{prefix}-{uuid.uuid4().hex}"


@dataclass
class Response:
    status: int
    headers: Mapping[str, str]
    body: bytes

    def json(self) -> Any:
        if not self.body:
            return None
        return json.loads(self.body.decode("utf-8"))

    def header(self, name: str, default: Optional[str] = None) -> Optional[str]:
        # http.client headers are case-insensitive, but our mapping may be plain.
        for key, value in self.headers.items():
            if key.lower() == name.lower():
                return value
        return default


class TransportError(RuntimeError):
    """Connection-level failure (nothing is known about server state)."""


def _split_url(url: str) -> Tuple[str, int, str, bool]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme or "http"
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    return host, port, path, scheme == "https"


def request(method: str, url: str, headers: Optional[Mapping[str, str]] = None,
            body: Optional[bytes] = None, timeout: float = 30.0,
            conn: Optional[http.client.HTTPConnection] = None) -> Response:
    """Perform an HTTP request.

    Raises :class:`TransportError` on connection failures.  HTTP error statuses
    are returned as :class:`Response` (callers decide how to interpret them).
    """
    own_conn = conn is None
    try:
        if conn is None:
            host, port, path, tls = _split_url(url)
            if tls:
                conn = http.client.HTTPSConnection(host, port, timeout=timeout)
            else:
                conn = http.client.HTTPConnection(host, port, timeout=timeout)
        else:
            path = urllib.parse.urlsplit(url).path or "/"
            query = urllib.parse.urlsplit(url).query
            if query:
                path += "?" + query

        hdrs: Dict[str, str] = dict(headers or {})
        if body is not None and "Content-Length" not in hdrs:
            hdrs["Content-Length"] = str(len(body))
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        return Response(resp.status, {k: v for k, v in resp.getheaders()}, data)
    except (OSError, http.client.HTTPException, socket.error) as exc:
        raise TransportError(f"{method} {url} failed: {exc}") from exc
    finally:
        if own_conn and conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def json_request(method: str, url: str, payload: Any = None,
                 headers: Optional[Mapping[str, str]] = None,
                 timeout: float = 30.0) -> Response:
    body = None
    hdrs = dict(headers or {})
    if payload is not None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json; charset=utf-8")
    return request(method, url, headers=hdrs, body=body, timeout=timeout)


class UnixHTTPConnection(http.client.HTTPConnection):
    """HTTP connection over a Unix domain socket (Docker Engine API)."""

    def __init__(self, socket_path: str, timeout: float = 10.0):
        super().__init__("docker-local", timeout=timeout)
        self._unix_socket_path = socket_path

    def connect(self) -> None:  # type: ignore[override]
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._unix_socket_path)
        self.sock = sock


def unix_request(socket_path: str, method: str, path: str,
                 body: Optional[bytes] = None,
                 headers: Optional[Mapping[str, str]] = None,
                 timeout: float = 15.0) -> Response:
    conn = UnixHTTPConnection(socket_path, timeout=timeout)
    try:
        hdrs = dict(headers or {})
        if body is not None:
            hdrs["Content-Length"] = str(len(body))
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        return Response(resp.status, {k: v for k, v in resp.getheaders()}, data)
    except (OSError, http.client.HTTPException) as exc:
        raise TransportError(f"unix {method} {path} failed: {exc}") from exc
    finally:
        conn.close()


def safe_path_segment(value: str) -> str:
    """Percent-encode a package/request id for use as one URL path segment."""
    return urllib.parse.quote(value, safe="")


def env(name: str, default: Optional[str] = None) -> Optional[str]:
    import os
    return os.environ.get(name, default)


def env_int(name: str, default: int) -> int:
    raw = env(name)
    if raw is None or raw == "":
        return default
    try:
        return int(raw)
    except ValueError:
        return default
