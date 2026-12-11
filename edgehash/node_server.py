"""Independent storage node container entrypoint.

Serves the per-shard package API used by the gateway plus the internal
migration/control endpoints.  Nodes never talk to each other; the gateway
orchestrates moves.
"""

from __future__ import annotations

import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

from . import ring
from .httputil import BurstThreadingHTTPServer, env, env_int, now_ms
from .store import NodeStore, StoreError

MAX_BODY_BYTES = 256 * 1024 * 1024


def _split_path(path: str) -> Tuple[str, ...]:
    return [seg for seg in urlparse(path).path.split("/") if seg]


class NodeHandler(BaseHTTPRequestHandler):
    server_version = "EdgeHashNode/1.0"
    app: "NodeApplication"  # set on the server instance

    # Quieter, single-line logs to stderr (docker logs friendly).
    def log_message(self, fmt: str, *args: Any) -> None:
        if os.environ.get("LOG_HTTP", "0") == "1":
            sys.stderr.write(f"[node {self.app.store.node_id}] "
                             + fmt % args + "\n")

    # ------------------------------------------------------------- helpers
    def _send_json(self, status: int, payload: Any,
                   headers: Optional[Dict[str, str]] = None) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Node-Id", self.app.store.node_id)
        if headers:
            for key, value in headers.items():
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _send_bytes(self, status: int, data: bytes,
                    content_type: str = "application/octet-stream",
                    headers: Optional[Dict[str, str]] = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Node-Id", self.app.store.node_id)
        if headers:
            for key, value in headers.items():
                self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY_BYTES:
            raise StoreError(413, "BODY_TOO_LARGE",
                             f"body exceeds {MAX_BODY_BYTES} bytes")
        if length == 0:
            return b""
        chunks = []
        remaining = length
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 1 << 20))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _handle_store_error(self, exc: StoreError) -> None:
        self._send_json(exc.status, exc.to_payload())

    # --------------------------------------------------------------- GET
    def do_GET(self) -> None:  # noqa: N802
        try:
            parts = _split_path(self.path)
            if parts == ["health"]:
                stats = self.app.store.stats()
                self._send_json(200, {"ok": True, "service": "node",
                                      **stats})
                return
            if parts == ["internal", "stats"]:
                self._send_json(200, self.app.store.stats())
                return
            if parts == ["internal", "shards"]:
                stats = self.app.store.stats()
                self._send_json(200, {"ok": True,
                                      "shards": stats["shards"]})
                return
            if len(parts) >= 3 and parts[0] == "internal" and parts[1] == "shards":
                shard = int(parts[2])
                rest = parts[3:]
                from urllib.parse import unquote
                if not rest:
                    self._send_json(200, {"ok": True,
                                          "shard": shard,
                                          "stats": next(
                                              (s for s in self.app.store.stats()["shards"]
                                               if s["shard"] == shard), None)})
                    return
                if rest == ["export"]:
                    bundle = self.app.store.export_shard(shard)
                    self._send_json(200, bundle)
                    return
                # /internal/shards/<s>/pkgs/<pid>          -> metadata
                if len(rest) == 2 and rest[0] == "pkgs":
                    pid = unquote(rest[1])
                    record = self.app.store.get_record(shard, pid)
                    self._send_json(200, {"ok": True, "package": record})
                    return
                # /internal/shards/<s>/pkgs/<pid>/blob     -> raw bytes
                if len(rest) == 3 and rest[0] == "pkgs" and rest[2] == "blob":
                    pid = unquote(rest[1])
                    record, body = self.app.store.get_blob(shard, pid)
                    self._send_bytes(
                        200, body,
                        headers={
                            "X-Package-Id": pid,
                            "X-Shard": str(shard),
                            "X-Pkg-Version": str(record["version"]),
                            "X-Sha256": record["sha256"],
                            "X-Pkg-Size": str(record["size"]),
                            "X-Pkg-Status": record["status"],
                            "Cache-Control": "no-store",
                        })
                    return
            if parts == ["internal", "packages"]:
                self._send_json(200, {"ok": True,
                                      "node_id": self.app.store.node_id,
                                      "packages": self.app.store.list_packages()})
                return
            self._send_json(404, {"ok": False,
                                  "error": {"code": "NOT_FOUND",
                                            "message": self.path}})
        except StoreError as exc:
            self._handle_store_error(exc)
        except (ValueError, IndexError) as exc:
            self._send_json(400, {"ok": False,
                                   "error": {"code": "BAD_REQUEST",
                                             "message": str(exc)}})
        except Exception as exc:  # noqa: BLE001
            sys.stderr.write(f"[node] unhandled GET error: {exc!r}\n")
            self._send_json(500, {"ok": False,
                                   "error": {"code": "INTERNAL",
                                             "message": str(exc)}})

    # -------------------------------------------------------------- PUT
    def do_PUT(self) -> None:  # noqa: N802
        try:
            parts = _split_path(self.path)
            # /internal/shards/<s>/pkgs/<pid>
            if (len(parts) == 5 and parts[0] == "internal"
                    and parts[1] == "shards" and parts[3] == "pkgs"):
                shard = int(parts[2])
                from urllib.parse import unquote
                pid = unquote(parts[4])
                expected = int(self.headers.get("X-Expected-Version", ""))
                req_id = self.headers.get("X-Request-Id", "")
                claimed = self.headers.get("X-Sha256")
                body = self._read_body()
                # Defense in depth: the path shard must match key placement.
                expected_shard = ring.shard_of_key(pid)
                if expected_shard != shard:
                    raise StoreError(409, "SHARD_MISMATCH",
                                      f"package {pid} belongs to shard "
                                      f"{expected_shard}, not {shard}",
                                      {"expected_shard": expected_shard,
                                       "path_shard": shard})
                status, receipt = self.app.store.put_package(
                    shard, pid, body, claimed, req_id, expected)
                self._send_json(status, receipt)
                return
            self._send_json(404, {"ok": False,
                                  "error": {"code": "NOT_FOUND",
                                            "message": self.path}})
        except StoreError as exc:
            self._handle_store_error(exc)
        except (ValueError, TypeError) as exc:
            self._send_json(400, {"ok": False,
                                   "error": {"code": "BAD_REQUEST",
                                             "message": f"invalid headers: {exc}"}})
        except Exception as exc:  # noqa: BLE001
            sys.stderr.write(f"[node] unhandled PUT error: {exc!r}\n")
            self._send_json(500, {"ok": False,
                                   "error": {"code": "INTERNAL",
                                             "message": str(exc)}})

    # ------------------------------------------------------------ DELETE
    def do_DELETE(self) -> None:  # noqa: N802
        try:
            parts = _split_path(self.path)
            if (len(parts) == 5 and parts[0] == "internal"
                    and parts[1] == "shards" and parts[3] == "pkgs"):
                shard = int(parts[2])
                from urllib.parse import unquote
                pid = unquote(parts[4])
                expected = int(self.headers.get("X-Expected-Version", ""))
                req_id = self.headers.get("X-Request-Id", "")
                expected_shard = ring.shard_of_key(pid)
                if expected_shard != shard:
                    raise StoreError(
                        409, "SHARD_MISMATCH",
                        f"package {pid} belongs to shard {expected_shard}, "
                        f"not {shard}",
                        {"expected_shard": expected_shard, "path_shard": shard})
                status, receipt = self.app.store.delete_package(
                    shard, pid, req_id, expected)
                self._send_json(status, receipt)
                return
            self._send_json(404, {"ok": False,
                                  "error": {"code": "NOT_FOUND",
                                            "message": self.path}})
        except StoreError as exc:
            self._handle_store_error(exc)
        except (ValueError, TypeError) as exc:
            self._send_json(400, {"ok": False,
                                   "error": {"code": "BAD_REQUEST",
                                             "message": f"invalid headers: {exc}"}})
        except Exception as exc:  # noqa: BLE001
            sys.stderr.write(f"[node] unhandled DELETE error: {exc!r}\n")
            self._send_json(500, {"ok": False,
                                   "error": {"code": "INTERNAL",
                                             "message": str(exc)}})

    # ------------------------------------------------------------- POST
    def do_POST(self) -> None:  # noqa: N802
        try:
            parts = _split_path(self.path)
            if len(parts) >= 4 and parts[0] == "internal" and parts[1] == "shards":
                shard = int(parts[2])
                action = parts[3]
                payload: Dict[str, Any] = {}
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    raw = self._read_body()
                    payload = json.loads(raw.decode("utf-8")) if raw else {}
                mid = payload.get("migration_id", "")
                if action == "fence":
                    self._send_json(200, self.app.store.fence_shard(shard, mid))
                    return
                if action == "unfence":
                    self._send_json(200,
                                    self.app.store.unfence_shard(shard, mid or None))
                    return
                if action == "commit":
                    self._send_json(200, self.app.store.commit_move(shard, mid))
                    return
                if action == "discard":
                    self._send_json(200, self.app.store.discard_import(shard, mid))
                    return
                if action == "import":
                    bundle = payload
                    result = self.app.store.import_shard(shard, mid, bundle)
                    self._send_json(200, result)
                    return
            self._send_json(404, {"ok": False,
                                  "error": {"code": "NOT_FOUND",
                                            "message": self.path}})
        except StoreError as exc:
            self._handle_store_error(exc)
        except (json.JSONDecodeError, ValueError) as exc:
            self._send_json(400, {"ok": False,
                                   "error": {"code": "BAD_JSON",
                                             "message": str(exc)}})
        except Exception as exc:  # noqa: BLE001
            sys.stderr.write(f"[node] unhandled POST error: {exc!r}\n")
            self._send_json(500, {"ok": False,
                                   "error": {"code": "INTERNAL",
                                             "message": str(exc)}})


class NodeApplication:
    def __init__(self, store: NodeStore):
        self.store = store
        self.started_ms = now_ms()


def build_server(node_id: str, host: str, port: int, data_dir: str
                 ) -> BurstThreadingHTTPServer:
    store = NodeStore(data_dir, node_id)
    app = NodeApplication(store)

    server = BurstThreadingHTTPServer((host, port), NodeHandler)
    NodeHandler.app = app  # type: ignore[attr-defined]
    return server


def main() -> int:
    node_id = env("NODE_ID", "node-1") or "node-1"
    host = env("NODE_HOST", "0.0.0.0") or "0.0.0.0"
    port = env_int("NODE_PORT", 8101)
    data_dir = env("DATA_DIR", "/data") or "/data"
    server = build_server(node_id, host, port, data_dir)
    sys.stderr.write(
        f"[node] {node_id} listening on {host}:{port} (volume={data_dir})\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
