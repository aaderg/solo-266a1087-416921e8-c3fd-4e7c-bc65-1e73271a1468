"""Gateway: the only client-facing entry point.

Responsibilities:

* Serve the shard-ring scaling web console (static assets + JSON API).
* Route package reads/writes/deletes to the consistent-hash owner node.
* Coordinate online rebalancing (scale-out / drain) with a per-shard
  fence -> export -> import -> verify -> cutover -> purge protocol and
  gateway-side write gating so legal clients never observe a failure.
* Persist ring membership and effective placement.
* Aggregate node inventory and cross-check it against the ring and the
  load generator's observations (the reconciliation / 对账单 view).
* Reverse-proxy the load generator status/audit endpoints for the page.
* Optionally start a stopped third-node container through the Docker Engine
  Unix socket (best effort; otherwise the scale action reports the
  unreachable target and performs a lossless no-op rollback).
"""

from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from http.server import BaseHTTPRequestHandler
from typing import Any, Deque, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlparse

from . import ring
from .httputil import (BurstThreadingHTTPServer, TransportError, env, env_int,
                       iso_now, json_request, now_ms, request,
                       safe_path_segment, unix_request)
from .store import sha256_hex

WEB_DIR = Path(__file__).resolve().parent / "web"
MAX_BODY_BYTES = 256 * 1024 * 1024
FDT_BODY_LIMIT = 4 * 1024 * 1024 + 64 * 1024

CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
}


class GatewayError(Exception):
    def __init__(self, status: int, code: str, message: str,
                 extra: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.extra = extra or {}

    def payload(self) -> Dict[str, Any]:
        out = {"ok": False, "error": {"code": self.code,
                                       "message": self.message}}
        out["error"].update(self.extra)
        return out


@dataclass
class UpstreamResult:
    status: int
    headers: Dict[str, str]
    body: bytes
    node_id: str


def parse_node_urls(raw: str) -> Dict[str, str]:
    urls: Dict[str, str] = {}
    for item in raw.split(","):
        item = item.strip()
        if not item or "=" not in item:
            continue
        node_id, url = item.split("=", 1)
        urls[node_id.strip()] = url.strip().rstrip("/")
    return urls


def parse_container_names(raw: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for item in raw.split(","):
        item = item.strip()
        if not item or "=" not in item:
            continue
        node_id, name = item.split("=", 1)
        out[node_id.strip()] = name.strip()
    return out


class ClusterState:
    """Persisted membership + effective shard placement."""

    def __init__(self, state_dir: str, initial_members: List[str],
                 known_nodes: Dict[str, str]):
        self.path = Path(state_dir) / "ring-state.json"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.members: List[str] = list(initial_members)
        self.placement: Dict[int, str] = {}
        self.epoch = 1
        self.detached: Dict[str, Dict[str, str]] = {}
        self.history: List[Dict[str, Any]] = []
        self._load(initial_members, known_nodes)

    def _default_placement(self, members: List[str]) -> Dict[int, str]:
        return {s: o for s, o in ring.placement_for_members(members).items()}

    def _load(self, initial_members: List[str],
              known_nodes: Dict[str, str]) -> None:
        if self.path.exists():
            try:
                data = json.loads(self.path.read_text("utf-8"))
                self.members = [m for m in data.get("members", []) if m]
                if not self.members:
                    self.members = list(initial_members)
                raw_placement = data.get("placement") or {}
                self.placement = {int(k): v for k, v in raw_placement.items()}
                if len(self.placement) != ring.SHARD_COUNT:
                    self.placement = self._default_placement(self.members)
                self.epoch = int(data.get("epoch", 1))
                self.detached = data.get("detached", {}) or {}
                self.history = data.get("history", [])[-200:]
                return
            except Exception as exc:  # noqa: BLE001
                sys.stderr.write(f"[gateway] cannot load state: {exc}; "
                                 f"reinitializing\n")
        self.members = list(initial_members)
        self.placement = self._default_placement(self.members)
        self.epoch = 1
        self.detached = {
            nid: {"reason": "standby", "at": iso_now()}
            for nid in known_nodes if nid not in self.members
        }
        self.history = [{
            "at": iso_now(), "type": "init",
            "members": list(self.members),
            "message": f"initial ring with {len(self.members)} nodes",
        }]
        self.save()

    def save(self) -> None:
        data = {
            "epoch": self.epoch,
            "members": self.members,
            "placement": {str(s): o for s, o in sorted(self.placement.items())},
            "detached": self.detached,
            "history": self.history[-200:],
            "updated_at": iso_now(),
        }
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, indent=2, sort_keys=True), "utf-8")
        os.replace(tmp, self.path)

    def add_history(self, entry: Dict[str, Any]) -> None:
        entry.setdefault("at", iso_now())
        self.history.append(entry)
        if len(self.history) > 200:
            self.history = self.history[-200:]


class GatewayApp:
    def __init__(self):
        self.http_host = env("HTTP_HOST", "0.0.0.0") or "0.0.0.0"
        self.http_port = env_int("HTTP_PORT", 8080)
        self.state_dir = env("STATE_DIR", "/state") or "/state"
        self.urls = parse_node_urls(env(
            "NODE_URLS",
            "node-1=http://node-1:8101,"
            "node-2=http://node-2:8102,"
            "node-3=http://node-3:8103") or "")
        initial = [m.strip() for m in
                   (env("INITIAL_MEMBERS", "node-1,node-2") or "").split(",")
                   if m.strip()]
        self.initial_members = initial
        self.loadgen_url = (env("LOADGEN_URL", "http://loadgen:9090")
                            or "http://loadgen:9090").rstrip("/")
        self.docker_sock = env("DOCKER_SOCK", "/var/run/docker.sock") or ""
        self.auto_start = (env("AUTO_START_CONTAINERS", "1") or "1") != "0"
        self.container_names = parse_container_names(env(
            "NODE_CONTAINER_NAMES",
            "node-1=edge-node1,node-2=edge-node2,node-3=edge-node3") or "")
        self.probe_interval = env_int("PROBE_INTERVAL_SECONDS", 5)

        self.state = ClusterState(self.state_dir, initial, self.urls)

        # Device-tree (.dtb/.dtbo) services: quarantine writes, overlay
        # builds and the durable FDT request log.
        from .fdt_service import FdtService
        self.fdt = FdtService(self)

        self.rebalance_lock = threading.Lock()
        self.cond = threading.Condition()
        self.phase: Dict[int, str] = {}  # shard -> migrating|serving

        self.node_health: Dict[str, Dict[str, Any]] = {}
        self.rtt: Dict[str, Deque[float]] = {n: deque(maxlen=300)
                                              for n in self.urls}
        self.events: Deque[Dict[str, Any]] = deque(maxlen=300)
        self.started_ms = now_ms()
        self._stop = threading.Event()

        self.log_event("gateway_start", "gateway initialized",
                       members=self.state.members, epoch=self.state.epoch)
        self._probe_thread = threading.Thread(target=self._probe_loop,
                                               name="node-probe", daemon=True)
        self._probe_thread.start()

    # ------------------------------------------------------------ events/log
    def log_event(self, kind: str, message: str, **data: Any) -> Dict[str, Any]:
        event = {"at": iso_now(), "ts_ms": now_ms(), "kind": kind,
                 "message": message, **data}
        self.events.append(event)
        sys.stderr.write(f"[gateway] {kind}: {message} {data if data else ''}\n")
        return event

    def events_list(self, limit: int = 100) -> List[Dict[str, Any]]:
        items = list(self.events)
        items[-limit:] if limit else items
        return list(reversed(items[-limit:]))

    def now_iso(self) -> str:
        return iso_now()

    # ------------------------------------------------------- node transport
    def record_rtt(self, node_id: str, rtt_ms: float, ok: bool) -> None:
        if node_id not in self.rtt:
            self.rtt[node_id] = deque(maxlen=300)
        if ok:
            self.rtt[node_id].append(rtt_ms)

    def avg_rtt(self, node_id: str) -> Optional[float]:
        samples = list(self.rtt.get(node_id, ()))[-50:]
        return round(sum(samples) / len(samples), 2) if samples else None

    def node_call(self, node_id: str, method: str, path: str,
                  body: Optional[bytes] = None,
                  headers: Optional[Dict[str, str]] = None,
                  timeout: float = 30.0) -> Tuple[int, Dict[str, str], bytes]:
        if node_id not in self.urls:
            raise GatewayError(400, "UNKNOWN_NODE", f"unknown node {node_id}")
        url = self.urls[node_id] + path
        started = time.monotonic()
        try:
            resp = request(method, url, headers=headers, body=body,
                            timeout=timeout)
        except TransportError as exc:
            self.record_rtt(node_id, (time.monotonic() - started) * 1000, False)
            raise GatewayError(502, "UPSTREAM_UNREACHABLE",
                                f"node {node_id} unreachable: {exc}") from exc
        rtt = (time.monotonic() - started) * 1000
        self.record_rtt(node_id, rtt, 200 <= resp.status < 500)
        return resp.status, dict(resp.headers), resp.body

    def node_json(self, node_id: str, method: str, path: str,
                  payload: Any = None, timeout: float = 30.0) -> Any:
        body = None
        headers: Dict[str, str] = {}
        if payload is not None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"
        status, _hdrs, raw = self.node_call(node_id, method, path, body,
                                            headers, timeout)
        try:
            data = json.loads(raw.decode("utf-8")) if raw else {}
        except json.JSONDecodeError:
            raise GatewayError(502, "BAD_UPSTREAM_JSON",
                                f"node {node_id} returned invalid JSON")
        if status >= 400:
            err = data.get("error", {}) if isinstance(data, dict) else {}
            raise GatewayError(status, err.get("code", "NODE_ERROR"),
                               err.get("message", f"node {node_id} HTTP {status}"),
                               {k: v for k, v in err.items()
                                if k not in ("code", "message")})
        return data

    # --------------------------------------------------------- health probe
    def _probe_loop(self) -> None:
        while not self._stop.wait(self.probe_interval):
            for node_id in list(self.urls):
                self.probe_node(node_id, quiet=True)

    def probe_node(self, node_id: str, quiet: bool = False) -> Dict[str, Any]:
        started = time.monotonic()
        try:
            status, _h, raw = self.node_call(node_id, "GET", "/health",
                                              timeout=3.0)
            rtt = (time.monotonic() - started) * 1000
            data = json.loads(raw.decode("utf-8"))
            self.node_health[node_id] = {
                "reachable": True, "healthy": bool(data.get("ok")),
                "status": status, "rtt_ms": round(rtt, 2),
                "checked_at": iso_now(),
                "stats": {k: data.get(k) for k in (
                    "shard_count", "live_packages", "deleted_packages",
                    "request_records", "bytes_live")},
            }
            return self.node_health[node_id]
        except GatewayError as exc:
            self.node_health[node_id] = {
                "reachable": False, "healthy": False,
                "error": exc.code + ": " + exc.message,
                "rtt_ms": None, "checked_at": iso_now(), "stats": None,
            }
            if not quiet:
                self.log_event("node_probe_failed", str(exc), node=node_id)
            return self.node_health[node_id]

    def wait_node_ready(self, node_id: str, timeout_s: float = 20.0) -> bool:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            health = self.probe_node(node_id)
            if health.get("reachable") and health.get("healthy"):
                return True
            time.sleep(1.0)
        return False

    def try_docker_start(self, node_id: str) -> Optional[str]:
        """Best-effort: start the node's compose container via Docker API."""
        if not self.auto_start or not self.docker_sock:
            return None
        if not os.path.exists(self.docker_sock):
            return None
        name = self.container_names.get(node_id, f"edge-{node_id}")
        try:
            resp = unix_request(self.docker_sock, "POST",
                                f"/containers/{name}/start", body=b"",
                                timeout=8.0)
            if resp.status in (204, 304):
                self.log_event("docker_container_started",
                               f"started container {name} for {node_id}",
                               container=name, status=resp.status)
                return name
            self.log_event("docker_start_failed",
                           f"cannot start {name}: HTTP {resp.status} "
                           f"{resp.body[:200]!r}", node=node_id)
        except TransportError as exc:
            self.log_event("docker_start_error", str(exc), node=node_id)
        return None

    def ensure_node_reachable(self, node_id: str,
                              allow_docker_start: bool = True,
                              timeout_s: float = 12.0) -> bool:
        if self.wait_node_ready(node_id, timeout_s=2.0):
            return True
        if allow_docker_start:
            self.try_docker_start(node_id)
            if self.wait_node_ready(node_id, timeout_s=timeout_s):
                return True
        return False

    # ------------------------------------------------------------- gate
    def _set_phase(self, shard: int, phase: str) -> None:
        with self.cond:
            self.phase[shard] = phase
            self.cond.notify_all()

    def wait_write_gate(self, shard: int, timeout_s: float = 120.0) -> None:
        deadline = time.monotonic() + timeout_s
        with self.cond:
            while self.phase.get(shard, "serving") == "migrating":
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise GatewayError(503, "MIGRATION_GATE_TIMEOUT",
                                        f"shard {shard} migration took too long")
                self.cond.wait(remaining)

    # --------------------------------------------------------- ring report
    def ring_report(self) -> Dict[str, Any]:
        with self.state.lock:
            members = list(self.state.members)
            epoch = self.state.epoch
            placement = dict(self.state.placement)
            detached = dict(self.state.detached)
        geometry = ring.ring_geometry(members)
        nodes: List[Dict[str, Any]] = []
        for node_id, url in self.urls.items():
            health = self.node_health.get(node_id) or self.probe_node(node_id, quiet=True)
            is_member = node_id in members
            if is_member:
                role = "active"
            elif node_id in detached:
                role = detached[node_id].get("reason", "detached")
            else:
                role = "standby"
            owned = [s for s, o in placement.items() if o == node_id]
            stats = health.get("stats") or {}
            nodes.append({
                "id": node_id,
                "url": url,
                "role": role,
                "member": is_member,
                "reachable": bool(health.get("reachable")),
                "healthy": bool(health.get("healthy")),
                "rtt_ms_probe": health.get("rtt_ms"),
                "rtt_ms_avg": self.avg_rtt(node_id),
                "checked_at": health.get("checked_at"),
                "owned_shards": len(owned),
                "shard_ids": owned,
                "live_packages": stats.get("live_packages") or 0,
                "deleted_packages": stats.get("deleted_packages") or 0,
                "request_records": stats.get("request_records") or 0,
                "bytes_live": stats.get("bytes_live") or 0,
                "error": health.get("error"),
            })
        return {
            "ok": True,
            "service": "gateway",
            "epoch": epoch,
            "members": members,
            "placement": {str(s): o for s, o in sorted(placement.items())},
            "geometry": geometry,
            "nodes": nodes,
            "events": self.events_list(80),
            "uptime_seconds": int((now_ms() - self.started_ms) / 1000),
            "loadgen_url": self.loadgen_url,
        }

    # ------------------------------------------------------ package routing
    def owner_of(self, package_id: str) -> Tuple[int, str]:
        shard = ring.shard_of_key(package_id)
        with self.state.lock:
            owner = self.state.placement.get(shard)
        if owner is None:
            raise GatewayError(500, "PLACEMENT_MISSING",
                               f"no placement for shard {shard}")
        return shard, owner

    def forward_write(self, method: str, package_id: str, body: bytes,
                      headers: Dict[str, str]) -> UpstreamResult:
        shard = ring.shard_of_key(package_id)
        path = (f"/internal/shards/{shard}/pkgs/"
                f"{safe_path_segment(package_id)}")
        last_result: Optional[UpstreamResult] = None
        for attempt in range(8):
            # Wait for any in-flight migration of this shard to cut over (or
            # roll back).  The check-then-forward window below can still race
            # the fence; a SHARD_FENCED rejection is produced before any state
            # or idempotency record is written, so retrying the identical
            # request after the gate reopens is safe and makes the handoff
            # invisible to clients (legal requests never fail on migration).
            self.wait_write_gate(shard)
            with self.state.lock:
                owner = self.state.placement[shard]
            status, resp_headers, raw = self.node_call(
                owner, method, path, body=body, headers=headers, timeout=60.0)
            relayed = self._filter_relay_headers(resp_headers)
            relayed["X-Owner-Node"] = owner
            relayed["X-Shard"] = str(shard)
            last_result = UpstreamResult(status, relayed, raw, owner)
            if status == 503:
                code = None
                try:
                    code = (json.loads(raw or b"{}").get("error") or {}).get("code")
                except (json.JSONDecodeError, AttributeError):
                    code = None
                if code == "SHARD_FENCED" and attempt < 7:
                    self.log_event(
                        "write_retried_after_fence",
                        f"{method} {package_id} hit fenced shard {shard} "
                        f"on {owner}; retrying through gate",
                        shard=shard, owner=owner, attempt=attempt + 1)
                    time.sleep(min(0.2, 0.02 * (attempt + 1)))
                    continue
            return last_result
        assert last_result is not None
        return last_result

    def forward_read_meta(self, package_id: str) -> Tuple[Dict[str, Any], int, str]:
        shard, owner = self.owner_of(package_id)
        path = (f"/internal/shards/{shard}/pkgs/"
                f"{safe_path_segment(package_id)}")
        data = self.node_json(owner, "GET", path, timeout=30)
        return data, shard, owner

    def forward_read_blob(self, package_id: str) -> UpstreamResult:
        shard, owner = self.owner_of(package_id)
        path = (f"/internal/shards/{shard}/pkgs/"
                f"{safe_path_segment(package_id)}/blob")
        status, headers, raw = self.node_call(owner, "GET", path, timeout=60)
        out = self._filter_relay_headers(headers)
        out["X-Owner-Node"] = owner
        out["X-Shard"] = str(shard)
        return UpstreamResult(status, out, raw, owner)

    @staticmethod
    def _filter_relay_headers(headers: Dict[str, str]) -> Dict[str, str]:
        allow = {"content-type", "x-package-id", "x-shard", "x-pkg-version",
                 "x-sha256", "x-pkg-size", "x-pkg-status", "cache-control",
                 "x-node-id"}
        return {k: v for k, v in headers.items() if k.lower() in allow}

    def list_packages(self, prefix: Optional[str] = None,
                      status_filter: Optional[str] = None
                      ) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        errors: List[str] = []
        for node_id in list(self.state.members):
            try:
                data = self.node_json(node_id, "GET", "/internal/packages",
                                      timeout=20)
                for rec in data.get("packages", []):
                    rec = dict(rec)
                    rec.setdefault("node_id", node_id)
                    items.append(rec)
            except GatewayError as exc:
                errors.append(f"{node_id}: {exc.code}")
        if errors and not items:
            raise GatewayError(502, "NODES_UNAVAILABLE",
                                "cannot list packages: " + "; ".join(errors))
        if prefix:
            items = [r for r in items if r.get("id", "").startswith(prefix)]
        if status_filter and status_filter != "all":
            items = [r for r in items if r.get("status") == status_filter]
        items.sort(key=lambda r: r.get("id", ""))
        return items

    # ----------------------------------------------------------- rebalance
    def rebalance(self, action: str, node_id: str) -> Dict[str, Any]:
        if action not in ("scale-out", "drain"):
            raise GatewayError(400, "BAD_ACTION", f"unknown action {action}")
        if node_id not in self.urls:
            raise GatewayError(400, "UNKNOWN_NODE",
                                f"node {node_id} is not configured")
        if not self.rebalance_lock.acquire(blocking=False):
            raise GatewayError(409, "REBALANCE_IN_PROGRESS",
                                "another rebalance is already running")
        try:
            return self._rebalance_locked(action, node_id)
        finally:
            self.rebalance_lock.release()

    def _rebalance_locked(self, action: str, node_id: str) -> Dict[str, Any]:
        with self.state.lock:
            current = list(self.state.members)
        self.log_event("rebalance_start",
                       f"{action} on {node_id}", action=action, node=node_id,
                       members_before=current)

        # ---- build desired membership -------------------------------------
        if action == "scale-out":
            if node_id in current:
                return self._already_member_report(node_id)
            # Preflight the NEW target.  Unreachable => zero changes, which
            # is the required lossless rollback for this path.
            if not self.ensure_node_reachable(node_id,
                                              allow_docker_start=True,
                                              timeout_s=15.0):
                self.log_event("scale_aborted_target_unreachable",
                               f"{node_id} unreachable; ring unchanged",
                               node=node_id, rolled_back=True)
                raise GatewayError(
                    503, "TARGET_UNREACHABLE",
                    f"扩容目标 {node_id} 不可达（健康检查失败）；"
                    f"未迁移任何分片，环归属保持原样（无损回退）",
                    {"rolled_back": True, "node_id": node_id,
                     "members": current})
            new_members = current + [node_id]
        else:  # drain
            if node_id not in current:
                raise GatewayError(409, "NODE_NOT_ACTIVE",
                                    f"node {node_id} is not an active ring member",
                                    {"members": current})
            # Source must be reachable to move its shards.
            if not self.wait_node_ready(node_id, timeout_s=6.0):
                raise GatewayError(
                    503, "SOURCE_UNREACHABLE",
                    f"待摘流节点 {node_id} 不可达，无法迁移其分片；"
                    f"成员关系保持不变",
                    {"rolled_back": True, "node_id": node_id})
            remaining = [m for m in current if m != node_id]
            for m in remaining:
                if not self.wait_node_ready(m, timeout_s=4.0):
                    raise GatewayError(
                        503, "TARGET_UNREACHABLE",
                        f"迁移目标 {m} 不可达；drain 中止，环不变",
                        {"rolled_back": True, "node_id": m})
            new_members = remaining

        desired = ring.placement_for_members(new_members)
        with self.state.lock:
            old_placement = dict(self.state.placement)
        plan: List[Tuple[int, str, str]] = [
            (s, old_placement[s], desired[s])
            for s in range(ring.SHARD_COUNT)
            if old_placement.get(s) != desired[s]
        ]
        self.log_event("rebalance_plan",
                       f"{len(plan)} shard(s) change ownership",
                       changed_shards=len(plan),
                       moves=[{"shard": s, "from": a, "to": b}
                              for s, a, b in plan[:200]])

        results: List[Dict[str, Any]] = []
        for shard, src, dst in plan:
            try:
                res = self._migrate_shard(shard, src, dst)
                results.append(res)
                self.log_event("shard_migrated",
                               f"shard {shard} {src} -> {dst}",
                               shard=shard, **{k: res.get(k) for k in
                                                ("live_packages", "request_records",
                                                 "live_bytes")})
            except GatewayError as exc:
                self.log_event("shard_migration_failed",
                               f"shard {shard} {src}->{dst} failed: "
                               f"{exc.code} {exc.message}",
                               shard=shard, error=exc.code)
                results.append({"shard": shard, "from": src, "to": dst,
                                "status": "failed", "error_code": exc.code,
                                "error": exc.message})
                report = self.ring_report()
                report["rebalance"] = {
                    "action": action, "node_id": node_id,
                    "ok": False, "rolled_back": True,
                    "changed_shards": len(plan),
                    "completed_shards": len(results) - 1,
                    "results": results,
                    "members_before": current,
                    "members_after": list(self.state.members),
                }
                raise GatewayError(500, "REBALANCE_FAILED",
                                   f"分片 {shard} 迁移失败：{exc.message}；"
                                   f"该分片已回退到 {src}，其余分片保持可用",
                                   {"report": report}) from exc

        # ---- commit new membership ----------------------------------------
        with self.state.lock:
            self.state.members = new_members
            self.state.epoch += 1
            if action == "scale-out":
                self.state.detached.pop(node_id, None)
            else:
                self.state.detached[node_id] = {
                    "reason": "drained", "at": iso_now()}
            self.state.add_history({
                "type": action, "node": node_id,
                "members_before": current, "members_after": new_members,
                "changed_shards": len(plan),
            })
            self.state.save()

        self.log_event("rebalance_complete",
                       f"{action} {node_id} complete; "
                       f"{len(plan)} shard(s) moved; members={new_members}",
                       changed_shards=len(plan), members=new_members,
                       epoch=self.state.epoch)
        report = self.ring_report()
        report["rebalance"] = {
            "action": action, "node_id": node_id, "ok": True,
            "rolled_back": False, "changed_shards": len(plan),
            "migrated_shards": len(results),
            "results": results,
            "members_before": current, "members_after": new_members,
        }
        return report

    def _already_member_report(self, node_id: str) -> Dict[str, Any]:
        report = self.ring_report()
        report["rebalance"] = {
            "action": "scale-out", "node_id": node_id, "ok": True,
            "already_member": True, "changed_shards": 0, "results": [],
            "members_after": list(self.state.members)}
        return report

    def _migrate_shard(self, shard: int, src: str, dst: str) -> Dict[str, Any]:
        mid = uuid.uuid4().hex
        cut_over = False
        self._set_phase(shard, "migrating")
        try:
            # 1) Fence the source: drains in-flight writes, blocks new ones.
            self.node_json(src, "POST",
                           f"/internal/shards/{shard}/fence",
                           {"migration_id": mid}, timeout=15)
            # 2) Consistent export (source is fenced -> no mutations).
            bundle = self.node_json(src, "GET",
                                    f"/internal/shards/{shard}/export",
                                    timeout=120)
            # 3) Import to target with digest/manifest verification.
            imported = self.node_json(dst, "POST",
                                      f"/internal/shards/{shard}/import",
                                      bundle, timeout=180)
            em = bundle.get("manifest", {})
            im = imported.get("manifest", {})
            for key in ("package_records", "live_packages",
                        "deleted_packages", "request_records", "live_bytes"):
                if int(em.get(key, -1)) != int(im.get(key, -2)):
                    raise GatewayError(
                        500, "MIGRATION_MANIFEST_MISMATCH",
                        f"shard {shard} manifest mismatch on {key}: "
                        f"export={em.get(key)} import={im.get(key)}")

            # 4) Cut over: durable placement switch + release write gate.
            with self.state.lock:
                self.state.placement[shard] = dst
                self.state.save()
            cut_over = True
            self._set_phase(shard, "serving")

            # 5) Purge the moved copy from the source (unique ownership copy).
            last_exc: Optional[Exception] = None
            for attempt in range(3):
                try:
                    self.node_json(src, "POST",
                                   f"/internal/shards/{shard}/commit",
                                   {"migration_id": mid}, timeout=30)
                    last_exc = None
                    break
                except GatewayError as exc:  # pragma: no cover - local net
                    last_exc = exc
                    time.sleep(0.5 * (attempt + 1))
            if last_exc is not None:
                raise GatewayError(500, "SOURCE_PURGE_FAILED",
                                    f"shard {shard} cut over but source purge "
                                    f"failed: {last_exc}")
            return {"shard": shard, "from": src, "to": dst,
                    "migration_id": mid, "status": "migrated",
                    **im}
        except Exception:
            if not cut_over:
                # Lossless per-shard rollback: routing never left the source.
                try:
                    self.node_json(dst, "POST",
                                   f"/internal/shards/{shard}/discard",
                                   {"migration_id": mid}, timeout=30)
                except GatewayError:
                    pass
                try:
                    self.node_json(src, "POST",
                                   f"/internal/shards/{shard}/unfence",
                                   {"migration_id": mid}, timeout=15)
                except GatewayError:
                    pass
                self._set_phase(shard, "serving")
            raise

    # ----------------------------------------------------------- reconcile
    def reconcile(self) -> Dict[str, Any]:
        report = self.ring_report()
        expected_placement = report["placement"]
        members = report["members"]

        # Fresh client-side observation first (meta scan through the gateway).
        # A cached periodic audit would otherwise compare stale versions
        # against live node inventory while the load generator keeps writing.
        loadgen_audit: Dict[str, Any] = {}
        loadgen_status: Dict[str, Any] = {}
        loadgen_error: Optional[str] = None
        try:
            resp = json_request(
                "POST", f"{self.loadgen_url}/audit/run",
                payload={"full": False}, timeout=90.0)
            if resp.status == 200:
                lg = resp.json()
                loadgen_audit = lg.get("audit", {}) or {}
                loadgen_status = {k: lg.get(k) for k in
                                  ("counters", "violations")}
            else:
                loadgen_error = f"loadgen /audit/run HTTP {resp.status}"
        except TransportError as exc:
            loadgen_error = str(exc)

        holders: Dict[str, List[Dict[str, Any]]] = {}
        node_errors: List[str] = []
        for node_id in members:
            try:
                data = self.node_json(node_id, "GET", "/internal/packages",
                                      timeout=20)
            except GatewayError as exc:
                node_errors.append(f"{node_id}: {exc.code}")
                continue
            for rec in data.get("packages", []):
                holders.setdefault(rec["id"], []).append(
                    {"node": node_id, "record": rec})

        all_pids = sorted(set(holders) | set(loadgen_audit))
        rows: List[Dict[str, Any]] = []
        mismatch_ids: List[str] = []
        skew_ids: List[str] = []
        live_node_counts: Dict[str, int] = {m: 0 for m in self.urls}
        for pid in all_pids:
            shard = ring.shard_of_key(pid)
            expected_owner = expected_placement.get(str(shard))
            copies = holders.get(pid, [])
            holder_nodes = [c["node"] for c in copies]
            live_copies = [c for c in copies
                           if c["record"].get("status") == "live"]
            tomb_copies = [c for c in copies
                           if c["record"].get("status") == "deleted"]
            canonical = (live_copies[0]["record"] if live_copies
                         else tomb_copies[0]["record"] if tomb_copies else None)
            if canonical is not None and canonical.get("status") == "live":
                live_node_counts[canonical["node_id"]] = \
                    live_node_counts.get(canonical["node_id"], 0) + 1
            obs = loadgen_audit.get(pid) or {}
            issues: List[str] = []
            version_skew = False
            if not copies:
                issues.append("no_replica")
            if len(copies) != 1:
                issues.append(f"copy_count={len(copies)}")
            if expected_owner and expected_owner not in holder_nodes:
                issues.append("ring_owner_missing_copy")
            extra_owners = [n for n in holder_nodes if n != expected_owner]
            if extra_owners:
                issues.append("non_owner_copy:" + ",".join(extra_owners))
            if obs:
                if obs.get("owner") and obs.get("owner") != expected_owner:
                    issues.append("loadgen_owner_mismatch")
                if canonical is not None and obs.get("version") is not None:
                    obs_ver = int(obs["version"])
                    cur_ver = int(canonical.get("version", -1))
                    if obs_ver > cur_ver:
                        issues.append("loadgen_version_future")
                    elif obs_ver < cur_ver:
                        # Audit scan ran before the inventory fanout; the
                        # continuous workload committed newer versions in
                        # between.  Ownership is still compared strictly.
                        version_skew = True
                        skew_ids.append(pid)
                    elif obs.get("sha256") and \
                            obs["sha256"] != canonical.get("sha256"):
                        issues.append("loadgen_sha_mismatch")
            if issues:
                mismatch_ids.append(pid)
            rows.append({
                "package_id": pid,
                "shard": shard,
                "expected_owner": expected_owner,
                "holder_nodes": holder_nodes,
                "actual_owner": holder_nodes[0] if holder_nodes else None,
                "copy_count": len(copies),
                "status": canonical.get("status") if canonical else "unknown",
                "version": canonical.get("version") if canonical else None,
                "sha256": canonical.get("sha256") if canonical else None,
                "size": canonical.get("size") if canonical else None,
                "loadgen_owner": obs.get("owner"),
                "loadgen_version": obs.get("version"),
                "loadgen_sha256": obs.get("sha256"),
                "version_skew": version_skew,
                "consistent": not issues,
                "issues": issues,
            })

        active_live = {m: live_node_counts.get(m, 0) for m in members}
        nonempty_subsets = all(c > 0 for c in active_live.values()) and \
            len(active_live) > 0
        lg_violations = loadgen_status.get("violations") or []
        summary = {
            "package_rows": len(rows),
            "live_packages": sum(1 for r in rows if r["status"] == "live"),
            "deleted_tombstones": sum(1 for r in rows
                                       if r["status"] == "deleted"),
            "mismatch_packages": len(mismatch_ids),
            "version_skew_packages": len(set(skew_ids)),
            "unique_ownership_copy": all(r["copy_count"] == 1 for r in rows)
            if rows else True,
            "ring_owner_matches_copy": all(
                r["expected_owner"] in r["holder_nodes"] for r in rows
                if r["expected_owner"]),
            "loadgen_observations": len(loadgen_audit),
            "loadgen_violations": len(lg_violations),
            "active_node_live_counts": active_live,
            "each_active_node_nonempty": nonempty_subsets,
            "node_errors": node_errors,
            "loadgen_error": loadgen_error,
        }
        return {
            "ok": not mismatch_ids and not node_errors
            and not lg_violations and nonempty_subsets
            and not loadgen_error,
            "generated_at": iso_now(),
            "epoch": report["epoch"],
            "members": members,
            "summary": summary,
            "rows": rows,
            "loadgen": loadgen_status,
            "loadgen_violations": lg_violations,
        }

    # ----------------------------------------------------- loadgen proxy
    def proxy_loadgen(self, method: str, rest_path: str,
                      body: bytes, headers: Dict[str, str]) -> UpstreamResult:
        url = f"{self.loadgen_url}/{rest_path.lstrip('/')}"
        started = time.monotonic()
        try:
            resp = request(method, url, headers=headers or None,
                            body=body if body else None, timeout=180)
        except TransportError as exc:
            raise GatewayError(502, "LOADGEN_UNREACHABLE",
                                f"load generator unreachable: {exc}") from exc
        self.record_rtt("loadgen", (time.monotonic() - started) * 1000,
                        200 <= resp.status < 500)
        out = {k: v for k, v in resp.headers.items()
               if k.lower() in ("content-type", "cache-control")}
        return UpstreamResult(resp.status, out, resp.body, "loadgen")


class GatewayHandler(BaseHTTPRequestHandler):
    server_version = "EdgeHashGateway/1.0"
    app: GatewayApp

    def log_message(self, fmt: str, *args: Any) -> None:
        if os.environ.get("LOG_HTTP", "0") == "1":
            sys.stderr.write("[gateway] " + fmt % args + "\n")

    # ------------------------------------------------------------ helpers
    def _send_json(self, status: int, payload: Any,
                   headers: Optional[Dict[str, str]] = None) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _send_upstream(self, result: UpstreamResult) -> None:
        self.send_response(result.status)
        sent = set()
        for key, value in result.headers.items():
            if key.lower() in ("content-length", "transfer-encoding",
                               "connection"):
                continue
            self.send_header(key, value)
            sent.add(key.lower())
        self.send_header("Content-Length", str(len(result.body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(result.body)

    def _send_static(self, rel: str) -> None:
        if rel in ("", "/"):
            rel = "index.html"
        rel = rel.lstrip("/")
        target = (WEB_DIR / rel).resolve()
        try:
            target.relative_to(WEB_DIR.resolve())
        except ValueError:
            self._send_json(403, {"ok": False, "error":
                                   {"code": "FORBIDDEN", "message": rel}})
            return
        if target.is_dir():
            target = target / "index.html"
        if not target.is_file():
            self._send_json(404, {"ok": False, "error":
                                   {"code": "NOT_FOUND", "message": rel}})
            return
        data = target.read_bytes()
        ctype = CONTENT_TYPES.get(target.suffix, "application/octet-stream")
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        if rel.endswith(".html"):
            self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _read_body(self, limit: int = MAX_BODY_BYTES) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        if length > limit:
            raise GatewayError(413, "BODY_TOO_LARGE",
                               f"body exceeds {limit} bytes")
        if length <= 0:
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

    def _client_headers(self, names: Tuple[str, ...]) -> Dict[str, str]:
        return {name: self.headers[name] for name in names
                if self.headers.get(name) is not None}

    def _handle_gateway_error(self, exc: GatewayError) -> None:
        self._send_json(exc.status, exc.payload())

    # --------------------------------------------------------------- FDT
    @staticmethod
    def _is_fdt_package(pid: str) -> bool:
        lowered = pid.lower()
        return lowered.endswith(".dtb") or lowered.endswith(".dtbo")

    def _handle_fdt_get(self, path: str, query: Dict[str, List[str]]) -> None:
        from .fdt_service import FdtRequestError
        segments = [unquote(s) for s in path.split("/") if s]
        # ['api','fdt', ...]
        rest = segments[2:]
        try:
            if rest == ["packages"]:
                self._send_json(200, {"ok": True,
                                      "packages":
                                      self.app.fdt.list_fdt_packages()})
                return
            if rest == ["requests"]:
                limit = int(query.get("limit", ["100"])[0])
                self._send_json(200, {"ok": True,
                                      "requests":
                                      self.app.fdt.request_records(limit)})
                return
            if rest == ["samples"]:
                from .fdt import samples as fdt_samples
                self._send_json(200, {
                    "ok": True,
                    "samples": [{"name": name, "description": desc,
                                 "kind": fdt_samples.SAMPLE_KIND[name],
                                 "valid": fdt_samples.is_valid_sample(name)}
                                for name, desc in fdt_samples.SAMPLES.items()]})
                return
            if len(rest) == 2 and rest[0] == "packages":
                self._send_json(200, self.app.fdt.detail(rest[1]))
                return
            if len(rest) == 3 and rest[0] == "validate":
                version = None
                if query.get("version"):
                    version = int(query["version"][0])
                self._send_json(200, self.app.fdt.validate_package(rest[1],
                                                                   version))
                return
            self._send_json(404, {"ok": False, "error":
                                   {"code": "NOT_FOUND", "message": path}})
        except FdtRequestError as exc:
            self._send_json(exc.status, exc.payload())
        except ValueError as exc:
            self._send_json(400, {"ok": False, "error":
                                   {"code": "BAD_REQUEST",
                                    "message": str(exc)}})

    def _handle_fdt_post(self, path: str, body: bytes) -> None:
        from .fdt_service import FdtRequestError
        segments = [unquote(s) for s in path.split("/") if s]
        rest = segments[2:]
        try:
            payload = json.loads(body.decode("utf-8") or "{}") \
                if body else {}
            if not isinstance(payload, dict):
                raise ValueError("JSON body must be an object")
        except (json.JSONDecodeError, ValueError) as exc:
            self._send_json(400, {"ok": False, "error":
                                   {"code": "BAD_JSON",
                                    "message": str(exc)}})
            return
        try:
            if rest == ["build"]:
                if payload.get("seed_samples"):
                    result = self.app.fdt.seed_samples(
                        str(payload.get("request_id") or "seed"))
                    self._send_json(200 if result["ok"] else 409, result)
                    return
                receipt = self.app.fdt.build(payload)
                self._send_json(200, receipt)
                return
            if rest == ["validate"]:
                pid = str(payload.get("package_id") or "")
                if not pid:
                    raise FdtRequestError(400, "MISSING_PACKAGE_ID",
                                          "package_id is required")
                version = payload.get("version")
                self._send_json(200, self.app.fdt.validate_package(
                    pid, int(version) if version is not None else None))
                return
            if rest == ["seed"]:
                result = self.app.fdt.seed_samples(
                    str(payload.get("request_id") or "seed"))
                self._send_json(200 if result["ok"] else 409, result)
                return
            self._send_json(404, {"ok": False, "error":
                                   {"code": "NOT_FOUND", "message": path}})
        except FdtRequestError as exc:
            self._send_json(exc.status, exc.payload())
        except GatewayError as exc:
            self._handle_gateway_error(exc)

    # --------------------------------------------------------------- GET
    def do_GET(self) -> None:  # noqa: N802
        try:
            parsed = urlparse(self.path)
            path = parsed.path
            query = parse_qs(parsed.query)
            if path in ("/", "/index.html", "/app.js", "/styles.css",
                        "/favicon.ico"):
                self._send_static(path)
                return
            if path == "/api/health":
                report = self.app.ring_report()
                self._send_json(200, {
                    "ok": True, "service": "gateway",
                    "epoch": report["epoch"], "members": report["members"],
                    "uptime_seconds": report["uptime_seconds"],
                    "nodes": [{k: n[k] for k in
                               ("id", "role", "reachable", "healthy",
                                "owned_shards", "live_packages",
                                "bytes_live", "rtt_ms_avg")}
                              for n in report["nodes"]]})
                return
            if path == "/api/ring":
                self._send_json(200, self.app.ring_report())
                return
            if path == "/api/events":
                limit = int(query.get("limit", ["100"])[0])
                self._send_json(200, {"ok": True,
                                      "events": self.app.events_list(limit)})
                return
            if path == "/api/reconcile":
                self._send_json(200, self.app.reconcile())
                return
            if path == "/api/packages":
                prefix = query.get("prefix", [None])[0]
                status_filter = query.get("status", ["all"])[0]
                limit = int(query.get("limit", ["500"])[0])
                items = self.app.list_packages(prefix, status_filter)
                self._send_json(200, {"ok": True, "packages": items[:limit],
                                      "total": len(items)})
                return
            if path.startswith("/api/fdt/"):
                self._handle_fdt_get(path, query)
                return
            if path.startswith("/api/loadgen/"):
                rest = path[len("/api/loadgen/"):]
                if parsed.query:
                    rest += "?" + parsed.query
                result = self.app.proxy_loadgen("GET", rest, b"",
                                                 {"Accept": "application/json"})
                self._send_upstream(result)
                return
            if path.startswith("/api/packages/"):
                segments = [unquote(s) for s in path.split("/") if s]
                # ['api','packages', pid] or [..., pid, 'blob']
                if len(segments) == 3:
                    pid = segments[2]
                    data, shard, owner = self.app.forward_read_meta(pid)
                    payload = {"ok": True, "package": data.get("package"),
                               "shard": shard, "owner_node": owner}
                    self._send_json(200, payload)
                    return
                if len(segments) == 4 and segments[3] == "blob":
                    pid = segments[2]
                    result = self.app.forward_read_blob(pid)
                    self._send_upstream(result)
                    return
            self._send_json(404, {"ok": False, "error":
                                   {"code": "NOT_FOUND", "message": path}})
        except GatewayError as exc:
            self._handle_gateway_error(exc)
        except Exception as exc:  # noqa: BLE001
            sys.stderr.write(f"[gateway] unhandled GET {self.path}: {exc!r}\n")
            self._send_json(500, {"ok": False, "error":
                                   {"code": "INTERNAL", "message": str(exc)}})

    # -------------------------------------------------------------- PUT
    def do_PUT(self) -> None:  # noqa: N802
        try:
            parsed = urlparse(self.path)
            path = parsed.path
            if path.startswith("/api/packages/"):
                segments = [unquote(s) for s in path.split("/") if s]
                if len(segments) != 3:
                    raise GatewayError(404, "NOT_FOUND", path)
                pid = segments[2]
                body = self._read_body(
                    FDT_BODY_LIMIT if self._is_fdt_package(pid)
                    else MAX_BODY_BYTES)
                headers = self._client_headers(
                    ("X-Request-Id", "X-Expected-Version", "X-Sha256",
                     "Content-Type"))
                if self._is_fdt_package(pid):
                    from .fdt_service import FdtRequestError
                    try:
                        expected_raw = headers.get("X-Expected-Version", "0")
                        expected = int(expected_raw or 0)
                    except ValueError:
                        raise GatewayError(
                            400, "INVALID_EXPECTED_VERSION",
                            "X-Expected-Version must be a non-negative "
                            "integer")
                    try:
                        receipt = self.app.fdt.quarantine_write(
                            pid, body, headers.get("X-Request-Id", ""),
                            expected, headers.get("X-Sha256"))
                    except FdtRequestError as exc:
                        self._send_json(exc.status, exc.payload())
                        return
                    self._send_json(200, receipt,
                                    {"X-Fdt-Quarantined": "1"})
                    return
                result = self.app.forward_write("PUT", pid, body, headers)
                self._send_upstream(result)
                return
            self._send_json(404, {"ok": False, "error":
                                   {"code": "NOT_FOUND", "message": path}})
        except GatewayError as exc:
            self._handle_gateway_error(exc)
        except Exception as exc:  # noqa: BLE001
            sys.stderr.write(f"[gateway] unhandled PUT {self.path}: {exc!r}\n")
            self._send_json(500, {"ok": False, "error":
                                   {"code": "INTERNAL", "message": str(exc)}})

    # ------------------------------------------------------------ DELETE
    def do_DELETE(self) -> None:  # noqa: N802
        try:
            path = urlparse(self.path).path
            if path.startswith("/api/packages/"):
                segments = [unquote(s) for s in path.split("/") if s]
                if len(segments) != 3:
                    raise GatewayError(404, "NOT_FOUND", path)
                pid = segments[2]
                body = self._read_body()
                headers = self._client_headers(
                    ("X-Request-Id", "X-Expected-Version", "Content-Type"))
                result = self.app.forward_write("DELETE", pid, body, headers)
                self._send_upstream(result)
                return
            self._send_json(404, {"ok": False, "error":
                                   {"code": "NOT_FOUND", "message": path}})
        except GatewayError as exc:
            self._handle_gateway_error(exc)
        except Exception as exc:  # noqa: BLE001
            sys.stderr.write(f"[gateway] unhandled DELETE {self.path}: {exc!r}\n")
            self._send_json(500, {"ok": False, "error":
                                   {"code": "INTERNAL", "message": str(exc)}})

    # ------------------------------------------------------------- POST
    def do_POST(self) -> None:  # noqa: N802
        try:
            parsed = urlparse(self.path)
            path = parsed.path
            body = self._read_body()
            if path == "/api/cluster/scale-out":
                payload = json.loads(body.decode("utf-8") or "{}")
                node_id = payload.get("node_id", "node-3")
                report = self.app.rebalance("scale-out", node_id)
                self._send_json(200, report)
                return
            if path == "/api/cluster/drain":
                payload = json.loads(body.decode("utf-8") or "{}")
                node_id = payload.get("node_id", "node-1")
                report = self.app.rebalance("drain", node_id)
                self._send_json(200, report)
                return
            if path == "/api/cluster/probe":
                payload = json.loads(body.decode("utf-8") or "{}")
                node_id = payload.get("node_id")
                if not node_id:
                    self._send_json(400, {"ok": False, "error":
                                           {"code": "BAD_REQUEST",
                                            "message": "node_id required"}})
                    return
                self._send_json(200, {"ok": True,
                                      "health": self.app.probe_node(node_id)})
                return
            if path.startswith("/api/fdt/"):
                self._handle_fdt_post(path, body)
                return
            if path.startswith("/api/loadgen/"):
                rest = path[len("/api/loadgen/"):]
                if parsed.query:
                    rest += "?" + parsed.query
                headers = self._client_headers(("Content-Type", "Accept"))
                result = self.app.proxy_loadgen("POST", rest, body, headers)
                self._send_upstream(result)
                return
            self._send_json(404, {"ok": False, "error":
                                   {"code": "NOT_FOUND", "message": path}})
        except GatewayError as exc:
            self._handle_gateway_error(exc)
        except json.JSONDecodeError as exc:
            self._send_json(400, {"ok": False, "error":
                                   {"code": "BAD_JSON", "message": str(exc)}})
        except Exception as exc:  # noqa: BLE001
            sys.stderr.write(f"[gateway] unhandled POST {self.path}: {exc!r}\n")
            self._send_json(500, {"ok": False, "error":
                                   {"code": "INTERNAL", "message": str(exc)}})


def build_gateway_server() -> BurstThreadingHTTPServer:
    app = GatewayApp()
    server = BurstThreadingHTTPServer((app.http_host, app.http_port),
                                      GatewayHandler)
    GatewayHandler.app = app  # type: ignore[attr-defined]
    return server


def main() -> int:
    server = build_gateway_server()
    app: GatewayApp = GatewayHandler.app  # type: ignore[attr-defined]
    sys.stderr.write(
        f"[gateway] listening on {app.http_host}:{app.http_port} "
        f"members={app.state.members} state={app.state_dir}\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        app._stop.set()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
