"""Concurrent pressure-test endpoint (independent container).

Runs a continuous mixed workload against the gateway while the ring is
expanded and drained:

* concurrent creates / conditional updates / conditional deletes /
  delete-and-recreate (expected version 0 with version continuation);
* resubmission of historical requests with the same request id + bytes,
  asserting the original receipt comes back (idempotency);
* read-back + SHA-256 verification of every payload;
* contention on the same package to exercise same-version CAS races.

It also exposes a small status/audit HTTP API used by the web console's
reconciliation panel and by ``edgehash.verify``.  Durable anchor requests
created during warmup (some selected to initially live on node-1) are
replayed after the drained node container is stopped, proving old request
numbers remain valid.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import signal
import sys
import threading
import time
import uuid
from collections import deque
from http.server import BaseHTTPRequestHandler
from typing import Any, Deque, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs, urlparse

from . import ring
from .httputil import (BurstThreadingHTTPServer, Response, TransportError, env,
                       env_int, request)

MAGIC = b"EDGEPKG1|"


def build_payload(package_id: str, nonce: int,
                  size: Optional[int] = None) -> bytes:
    """Deterministic binary package content for (id, nonce)."""
    if size is None:
        digest = hashlib.sha256(package_id.encode("utf-8")).hexdigest()
        size = 256 + int(digest[:8], 16) % (8192 - 256)
    header = (MAGIC + json.dumps(
        {"pid": package_id, "nonce": nonce, "size": size},
        sort_keys=True).encode("utf-8") + b"\n")
    seed = hashlib.sha256(MAGIC + package_id.encode() +
                          b"|" + str(nonce).encode()).digest()
    out = bytearray(header)
    block_index = 0
    while len(out) < size:
        out.extend(hashlib.sha256(seed + block_index.to_bytes(8, "big")).digest())
        block_index += 1
    return bytes(out[:size])


class Counters:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.values: Dict[str, int] = {}

    def inc(self, key: str, amount: int = 1) -> None:
        with self._lock:
            self.values[key] = self.values.get(key, 0) + amount

    def snapshot(self) -> Dict[str, int]:
        with self._lock:
            return dict(self.values)


class LoadGen:
    def __init__(self) -> None:
        self.base_url = (env("GATEWAY_URL", "http://gateway:8080")
                         or "http://gateway:8080").rstrip("/")
        self.status_port = env_int("STATUS_PORT", 9090)
        self.data_dir = env("DATA_DIR", "./.runtime/loadgen-data") or "./.runtime/loadgen-data"
        self.workers = env_int("WORKERS", 24)
        self.pool_size = env_int("POOL_SIZE", 120)
        self.duration = env_int("LOAD_DURATION_SECONDS", 0)
        self.timeout = env_int("REQUEST_TIMEOUT_SECONDS", 30)
        initial_raw = env("INITIAL_MEMBERS", "node-1,node-2") or "node-1,node-2"
        self.initial_members = [m.strip() for m in initial_raw.split(",") if m.strip()]
        self.run_id = uuid.uuid4().hex[:12]
        self.started_at = time.time()

        os.makedirs(self.data_dir, exist_ok=True)
        self.receipt_path = os.path.join(self.data_dir, "receipts.jsonl")
        self.anchors_path = os.path.join(self.data_dir, "anchors.json")
        self._log_fh = open(self.receipt_path, "a", encoding="utf-8")

        self.counters = Counters()
        self.violations: Deque[str] = deque(maxlen=300)
        self.events: Deque[Dict[str, Any]] = deque(maxlen=20000)
        self.events_lock = threading.Lock()

        self.state_lock = threading.RLock()
        self.version: Dict[str, int] = {}
        self.latest_bytes: Dict[str, bytes] = {}
        self.deleted: Set[str] = set()
        self.history: Deque[Dict[str, Any]] = deque(maxlen=8000)
        self.commits: Dict[str, List[Dict[str, Any]]] = {}
        self.audit: Dict[str, Dict[str, Any]] = {}
        self.audit_at: Optional[str] = None
        self.audit_lock = threading.Lock()
        self.warmup_done = False

        self.pool_ids: List[str] = [f"cfg-{i:05d}" for i in range(self.pool_size)]
        self.anchor_specs: List[Dict[str, Any]] = []
        self.life_ids: List[str] = [f"life-{i:02d}" for i in range(6)]
        self.all_ids: List[str] = list(self.pool_ids) + self.life_ids

        self.stop_event = threading.Event()
        self._rate_snapshot: Tuple[float, int] = (time.time(), 0)
        self.rate_per_sec = 0.0
        self._seq = 0
        self._seq_lock = threading.Lock()

    # ------------------------------------------------------------- logging
    def add_violation(self, message: str) -> None:
        self.violations.append(f"{time.strftime('%H:%M:%S')} {message}")
        self.counters.inc("violations")
        sys.stderr.write(f"[loadgen] VIOLATION: {message}\n")

    def next_seq(self) -> int:
        with self._seq_lock:
            self._seq += 1
            return self._seq

    def record(self, event: Dict[str, Any]) -> None:
        event.setdefault("ts", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        event.setdefault("run_id", self.run_id)
        line = json.dumps(event, ensure_ascii=False, sort_keys=True)
        with self.events_lock:
            self.events.append(event)
        self._log_fh.write(line + "\n")
        self._log_fh.flush()

    # ------------------------------------------------------------ HTTP call
    def call(self, method: str, path: str,
             headers: Optional[Dict[str, str]] = None,
             body: Optional[bytes] = None,
             timeout: Optional[float] = None) -> Response:
        return request(method, self.base_url + path, headers=headers,
                       body=body, timeout=timeout or self.timeout)

    def put_package(self, pid: str, req_id: str, expected: int,
                    body: bytes, sha: str) -> Response:
        return self.call("PUT", f"/api/packages/{_enc(pid)}",
                         headers={"X-Request-Id": req_id,
                                  "X-Expected-Version": str(expected),
                                  "X-Sha256": sha,
                                  "Content-Type": "application/octet-stream"},
                         body=body)

    def delete_package(self, pid: str, req_id: str, expected: int) -> Response:
        return self.call("DELETE", f"/api/packages/{_enc(pid)}",
                         headers={"X-Request-Id": req_id,
                                  "X-Expected-Version": str(expected)})

    # ------------------------------------------------------------- warmup
    def warmup(self) -> None:
        sys.stderr.write(f"[loadgen] run {self.run_id} warmup: "
                         f"{len(self.pool_ids)} pool packages\n")
        for i, pid in enumerate(self.pool_ids):
            self._create_once(pid, f"warm-create-{self.run_id}-{i}", 0,
                              build_payload(pid, 1))
        # Deterministic anchor set: pick ids whose initial ring owner is
        # node-1 (8) and node-2 (4), so post-drain replay covers node-1 data.
        wanted = {"node-1": 8, "node-2": 4}
        chosen: Dict[str, List[str]] = {"node-1": [], "node-2": []}
        k = 0
        while any(len(v) < wanted[n] for n, v in chosen.items()):
            candidate = f"anchor-{k:03d}"
            k += 1
            owner = ring.owner_for_shard(ring.shard_of_key(candidate),
                                         self.initial_members)
            if owner in wanted and len(chosen[owner]) < wanted[owner]:
                chosen[owner].append(candidate)
        anchor_ids = chosen["node-1"] + chosen["node-2"]
        self.all_ids = self.pool_ids + self.life_ids + anchor_ids
        for idx, pid in enumerate(anchor_ids):
            body = build_payload(pid, 1)
            sha = hashlib.sha256(body).hexdigest()
            req_id = f"anchor-create-{self.run_id}-{idx}"
            resp = self._create_once(pid, req_id, 0, body, sha=sha)
            receipt = resp.json()
            actual_owner = receipt.get("node_id")
            expected_owner = ring.owner_for_shard(
                ring.shard_of_key(pid), self.initial_members)
            if actual_owner != expected_owner:
                self.add_violation(f"anchor {pid} owner {actual_owner} != "
                                   f"ring {expected_owner}")
            spec = {"kind": "anchor-create", "method": "PUT", "pid": pid,
                    "req_id": req_id, "expected": 0, "sha": sha,
                    "body_b64": _b64(body), "receipt": receipt,
                    "initial_owner": actual_owner}
            self.anchor_specs.append(spec)
            self.history.append(self._history_from_spec(spec))
        # Lifecycle chain: create v1 -> delete at v1 -> recreate as v2.
        for k, pid in enumerate(self.life_ids):
            body1 = build_payload(pid, 1)
            sha1 = hashlib.sha256(body1).hexdigest()
            r_create = self._create_once(
                pid, f"life-create-{self.run_id}-{k}", 0, body1, sha=sha1)
            rc = r_create.json()
            spec_c = {"kind": "life-create", "method": "PUT", "pid": pid,
                      "req_id": rc["request_id"], "expected": 0, "sha": sha1,
                      "body_b64": _b64(body1), "receipt": rc}
            self.anchor_specs.append(spec_c)
            self.history.append(self._history_from_spec(spec_c))

            rd = self.delete_package(
                pid, f"life-delete-{self.run_id}-{k}", 1)
            if rd.status != 200 or not rd.json().get("ok"):
                self.add_violation(f"life {pid} delete failed: "
                                   f"{rd.status} {rd.body[:200]!r}")
            rdel = rd.json() if rd.status == 200 else {}
            spec_d = {"kind": "life-delete", "method": "DELETE", "pid": pid,
                      "req_id": f"life-delete-{self.run_id}-{k}",
                      "expected": 1, "sha": None, "body_b64": None,
                      "receipt": rdel}
            self.anchor_specs.append(spec_d)

            body2 = build_payload(pid, 2)
            sha2 = hashlib.sha256(body2).hexdigest()
            r_rec = self._create_once(
                pid, f"life-recreate-{self.run_id}-{k}", 0, body2, sha=sha2)
            rr = r_rec.json()
            if rr.get("version") != 2:
                self.add_violation(f"life {pid} recreate version "
                                   f"{rr.get('version')} != 2")
            spec_r = {"kind": "life-recreate", "method": "PUT", "pid": pid,
                      "req_id": f"life-recreate-{self.run_id}-{k}",
                      "expected": 0, "sha": sha2, "body_b64": _b64(body2),
                      "receipt": rr}
            self.anchor_specs.append(spec_r)
            self.history.append(self._history_from_spec(spec_r))
        try:
            with open(self.anchors_path, "w", encoding="utf-8") as fh:
                json.dump({"run_id": self.run_id,
                           "anchor_specs": self.anchor_specs}, fh)
        except OSError as exc:
            sys.stderr.write(f"[loadgen] cannot persist anchors: {exc}\n")
        self.warmup_done = True
        self.record({"op": "warmup_done", "anchors": len(self.anchor_specs),
                     "pool": self.pool_size})
        sys.stderr.write(f"[loadgen] warmup complete; anchors="
                         f"{len(self.anchor_specs)}\n")

    def _create_once(self, pid: str, req_id: str, expected: int,
                     body: bytes, sha: Optional[str] = None) -> Response:
        sha = sha or hashlib.sha256(body).hexdigest()
        last: Optional[Response] = None
        for attempt in range(5):
            try:
                resp = self.put_package(pid, req_id, expected, body, sha)
            except TransportError as exc:
                self.counters.inc("transport_errors")
                self.record({"op": "warmup_transport_retry", "pid": pid,
                             "req_id": req_id, "attempt": attempt,
                             "error": str(exc)})
                time.sleep(0.2 * (attempt + 1))
                continue
            last = resp
            if resp.status < 500:
                break
            self.counters.inc("transport_errors")
            time.sleep(0.2 * (attempt + 1))
        assert last is not None
        if last.status not in (200,):
            self.add_violation(f"warmup create {pid} failed "
                               f"{last.status}: {last.body[:300]!r}")
        else:
            receipt = last.json()
            with self.state_lock:
                self.version[pid] = receipt["version"]
                self.latest_bytes[pid] = body
                self.commits.setdefault(pid, []).append({
                    "version": receipt["version"], "req_id": req_id,
                    "owner": receipt.get("node_id"),
                    "shard": receipt.get("shard"), "action": receipt.get("action"),
                    "ts": time.time()})
        self.record({"op": "warmup_create", "pid": pid, "req_id": req_id,
                     "status": last.status,
                     "version": (last.json() or {}).get("version")
                     if last.status == 200 else None,
                     "owner": (last.json() or {}).get("node_id")
                     if last.status == 200 else None})
        return last

    def _history_from_spec(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        body = _unb64(spec["body_b64"]) if spec.get("body_b64") else None
        return {"method": spec["method"], "pid": spec["pid"],
                "req_id": spec["req_id"], "expected": spec["expected"],
                "sha": spec.get("sha"), "body": body,
                "receipt": spec.get("receipt", {})}

    # ------------------------------------------------------------- workers
    def worker_loop(self, wid: int) -> None:
        rng = random.Random(f"{self.run_id}-{wid}")
        while not self.stop_event.is_set():
            try:
                choice = rng.random()
                if choice < 0.30:
                    self.op_update(wid, rng)
                elif choice < 0.52:
                    self.op_delete(wid, rng)
                elif choice < 0.70:
                    self.op_recreate(wid, rng)
                elif choice < 0.85:
                    self.op_resubmit(wid, rng)
                else:
                    self.op_read(wid, rng)
            except Exception as exc:  # noqa: BLE001 - keep workers alive
                self.add_violation(f"worker {wid} crashed op: {exc!r}")
                time.sleep(0.5)
            time.sleep(rng.uniform(0.0, 0.015))

    def _current_version(self, pid: str) -> Optional[int]:
        with self.state_lock:
            cur = self.version.get(pid)
        if cur is not None:
            return cur
        try:
            resp = self.call("GET", f"/api/packages/{_enc(pid)}")
            if resp.status == 200:
                rec = resp.json()["package"]
                with self.state_lock:
                    self.version[pid] = rec["version"]
                    if rec["status"] == "deleted":
                        self.deleted.add(pid)
                return rec["version"]
        except TransportError:
            pass
        return None

    def op_update(self, wid: int, rng: random.Random) -> None:
        pid = rng.choice(self.pool_ids)
        for attempt in range(30):
            cur = self._current_version(pid)
            if cur is None:
                self.counters.inc("infra_exhausted")
                self.add_violation(f"update {pid}: cannot learn version")
                return
            body = build_payload(pid, cur + 1)
            sha = hashlib.sha256(body).hexdigest()
            req_id = f"upd-{self.run_id}-{wid}-{self.next_seq()}"
            t0 = time.monotonic()
            try:
                resp = self.put_package(pid, req_id, cur, body, sha)
            except TransportError as exc:
                self.counters.inc("transport_errors")
                # Safe retry of the SAME request id + bytes (idempotent).
                if self._retry_same_put(pid, req_id, cur, body, sha):
                    return
                self.counters.inc("infra_exhausted")
                self.add_violation(f"update {pid} transport exhausted: {exc}")
                return
            latency = round((time.monotonic() - t0) * 1000, 1)
            self.counters.inc("requests")
            if resp.status == 200:
                rc = resp.json()
                if rc.get("version") != cur + 1 or rc.get("sha256") != sha:
                    self.add_violation(
                        f"update {pid} receipt mismatch v={rc.get('version')} "
                        f"expected {cur + 1}")
                with self.state_lock:
                    self.version[pid] = rc["version"]
                    self.latest_bytes[pid] = body
                    self.deleted.discard(pid)
                    self.commits.setdefault(pid, []).append({
                        "version": rc["version"], "req_id": req_id,
                        "owner": rc.get("node_id"), "shard": rc.get("shard"),
                        "action": rc.get("action"), "ts": time.time()})
                    self.history.append({
                        "method": "PUT", "pid": pid, "req_id": req_id,
                        "expected": cur, "sha": sha, "body": body,
                        "receipt": rc})
                self.counters.inc("success_update")
                self.record({"op": "update", "worker": wid, "pid": pid,
                              "req_id": req_id, "expected": cur,
                              "status": 200, "version": rc["version"],
                              "sha256": sha, "owner": rc.get("node_id"),
                              "shard": rc.get("shard"), "latency_ms": latency,
                              "outcome": "ok"})
                return
            code = _error_code(resp)
            self.record({"op": "update", "worker": wid, "pid": pid,
                          "req_id": req_id, "expected": cur,
                          "status": resp.status, "code": code,
                          "latency_ms": latency, "outcome": code})
            if resp.status == 409 and code == "VERSION_MISMATCH":
                self.counters.inc("conflict_version")
                cur_v = _current_from_error(resp)
                status_now = _error_status(resp)
                if cur_v is not None:
                    with self.state_lock:
                        self.version[pid] = cur_v
                        if status_now == "deleted":
                            self.deleted.add(pid)
                if status_now == "deleted":
                    # A competing delete committed first; this conditional
                    # update can no longer apply until a recreate.  This is a
                    # normal same-version/state race outcome, not a failure.
                    self.counters.inc("conflict_deleted_superseded")
                    self.record({"op": "update", "worker": wid, "pid": pid,
                                  "req_id": req_id, "expected": cur,
                                  "status": 409, "code": code,
                                  "outcome": "superseded_by_delete"})
                    return
                conflict_backoff(attempt, rng)
                continue
            if resp.status == 409 and code == "REQUEST_ID_CONFLICT":
                self.counters.inc("conflict_req")
                self.add_violation(f"fresh request id collided: {req_id}")
                return
            if resp.status == 422 and code == "BAD_SHA256":
                self.counters.inc("bad_digest")
                self.add_violation(f"self-computed digest rejected for {pid}")
                return
            if resp.status >= 500:
                self.counters.inc("transport_errors")
                if self._retry_same_put(pid, req_id, cur, body, sha):
                    return
            self.counters.inc("infra_exhausted")
            self.add_violation(f"update {pid} unexpected {resp.status} "
                               f"{code}: {resp.body[:200]!r}")
            return
        self.counters.inc("infra_exhausted")
        self.add_violation(f"update {pid} contention retries exhausted")

    def _retry_same_put(self, pid: str, req_id: str, expected: int,
                        body: bytes, sha: str, tries: int = 4) -> bool:
        """Resend an in-doubt write with the identical request id."""
        for attempt in range(tries):
            time.sleep(0.15 * (attempt + 1))
            try:
                resp = self.put_package(pid, req_id, expected, body, sha)
            except TransportError:
                self.counters.inc("transport_errors")
                continue
            self.counters.inc("requests")
            if resp.status == 200:
                rc = resp.json()
                with self.state_lock:
                    self.version[pid] = rc["version"]
                    self.latest_bytes[pid] = body
                    self.deleted.discard(pid)
                    if rc.get("idempotent_replay"):
                        # The original attempt's response was lost, so its
                        # commit was never recorded locally; upsert by version
                        # to keep the per-package commit sequence complete.
                        commits = self.commits.setdefault(pid, [])
                        if not any(c["version"] == rc["version"]
                                  for c in commits):
                            commits.append({
                                "version": rc["version"], "req_id": req_id,
                                "owner": rc.get("node_id"),
                                "shard": rc.get("shard"),
                                "action": rc.get("action"),
                                "ts": time.time()})
                    else:
                        self.commits.setdefault(pid, []).append({
                            "version": rc["version"], "req_id": req_id,
                            "owner": rc.get("node_id"),
                            "shard": rc.get("shard"),
                            "action": rc.get("action"), "ts": time.time()})
                self.counters.inc("replay" if rc.get("idempotent_replay")
                                  else "success_update")
                self.record({"op": "update_retry", "pid": pid,
                              "req_id": req_id, "status": 200,
                              "replay": bool(rc.get("idempotent_replay")),
                              "version": rc.get("version"),
                              "owner": rc.get("node_id"), "outcome": "ok"})
                return True
            if resp.status < 500:
                # Deterministic rejection after the request reached the server.
                code = _error_code(resp)
                self.record({"op": "update_retry", "pid": pid,
                              "req_id": req_id, "status": resp.status,
                              "code": code, "outcome": code})
                return True
        return False

    def _retry_same_delete(self, pid: str, req_id: str, expected: int,
                          tries: int = 4) -> bool:
        """Resend an in-doubt delete with the identical request id."""
        for attempt in range(tries):
            time.sleep(0.12 * (attempt + 1))
            try:
                resp = self.delete_package(pid, req_id, expected)
            except TransportError:
                self.counters.inc("transport_errors")
                continue
            self.counters.inc("requests")
            if resp.status == 200:
                rc = resp.json()
                with self.state_lock:
                    self.version[pid] = rc["version"]
                    self.deleted.add(pid)
                self.counters.inc("replay" if rc.get("idempotent_replay")
                                  else "success_delete")
                self.record({"op": "delete_retry", "pid": pid,
                              "req_id": req_id, "status": 200,
                              "replay": bool(rc.get("idempotent_replay")),
                              "version": rc.get("version"),
                              "owner": rc.get("node_id"), "outcome": "ok"})
                return True
            if resp.status < 500:
                self.record({"op": "delete_retry", "pid": pid,
                              "req_id": req_id, "status": resp.status,
                              "code": _error_code(resp),
                              "outcome": _error_code(resp)})
                return True
        return False

    def op_delete(self, wid: int, rng: random.Random) -> None:
        pid = rng.choice(self.pool_ids)
        for attempt in range(30):
            cur = self._current_version(pid)
            if cur is None:
                return
            req_id = f"del-{self.run_id}-{wid}-{self.next_seq()}"
            t0 = time.monotonic()
            try:
                resp = self.delete_package(pid, req_id, cur)
            except TransportError as exc:
                self.counters.inc("transport_errors")
                if self._retry_same_delete(pid, req_id, cur):
                    return
                self.counters.inc("infra_exhausted")
                self.add_violation(f"delete {pid} transport exhausted: {exc}")
                return
            latency = round((time.monotonic() - t0) * 1000, 1)
            self.counters.inc("requests")
            if resp.status == 200:
                rc = resp.json()
                with self.state_lock:
                    self.version[pid] = rc["version"]
                    self.deleted.add(pid)
                    self.history.append({
                        "method": "DELETE", "pid": pid, "req_id": req_id,
                        "expected": cur, "sha": None, "body": None,
                        "receipt": rc})
                self.counters.inc("success_delete")
                self.record({"op": "delete", "worker": wid, "pid": pid,
                              "req_id": req_id, "expected": cur,
                              "status": 200, "version": rc["version"],
                              "owner": rc.get("node_id"),
                              "shard": rc.get("shard"), "latency_ms": latency,
                              "outcome": "deleted"})
                return
            code = _error_code(resp)
            self.record({"op": "delete", "worker": wid, "pid": pid,
                          "req_id": req_id, "expected": cur,
                          "status": resp.status, "code": code,
                          "latency_ms": latency, "outcome": code})
            if resp.status == 409 and code == "VERSION_MISMATCH":
                self.counters.inc("conflict_version")
                cur_v = _current_from_error(resp)
                status_now = _error_status(resp)
                if cur_v is not None:
                    with self.state_lock:
                        self.version[pid] = cur_v
                        if status_now == "deleted":
                            self.deleted.add(pid)
                if status_now == "deleted":
                    # Already deleted by a concurrent worker: the intended
                    # end state is reached; count it as a handled race.
                    self.counters.inc("delete_already_deleted")
                    self.record({"op": "delete", "worker": wid, "pid": pid,
                                  "req_id": req_id, "expected": cur,
                                  "status": 409, "code": code,
                                  "outcome": "already_deleted"})
                    return
                conflict_backoff(attempt, rng)
                continue
            if resp.status >= 500:
                self.counters.inc("transport_errors")
                if self._retry_same_delete(pid, req_id, cur):
                    return
            self.counters.inc("infra_exhausted")
            self.add_violation(f"delete {pid} unexpected {resp.status} {code}")
            return
        self.counters.inc("infra_exhausted")
        self.add_violation(f"delete {pid} retries exhausted")

    def op_recreate(self, wid: int, rng: random.Random) -> None:
        with self.state_lock:
            candidates = [p for p in self.deleted if p in set(self.pool_ids)]
        if not candidates:
            self.counters.inc("recreate_skip")
            return
        pid = rng.choice(candidates)
        with self.state_lock:
            last_v = self.version.get(pid, 0)
        # The content nonce only makes each payload unique/traceable; the
        # assigned version is authoritative because concurrent recreate and
        # delete races may advance the tombstone between our snapshot and the
        # commit.  Version continuation is verified globally from the commit
        # sequence and by the deterministic life-* anchor chain.
        nonce = self.next_seq()
        body = build_payload(pid, nonce)
        sha = hashlib.sha256(body).hexdigest()
        req_id = f"rec-{self.run_id}-{wid}-{self.next_seq()}"
        try:
            resp = self.put_package(pid, req_id, 0, body, sha)
        except TransportError as exc:
            self.counters.inc("transport_errors")
            self.add_violation(f"recreate {pid} transport: {exc}")
            return
        self.counters.inc("requests")
        if resp.status == 200:
            rc = resp.json()
            if rc.get("action") != "recreated":
                self.add_violation(f"recreate {pid} action={rc.get('action')}")
            if int(rc.get("version", 0)) <= last_v:
                self.add_violation(
                    f"recreate {pid} version {rc.get('version')} did not "
                    f"advance above last known {last_v} (version regression)")
            with self.state_lock:
                self.version[pid] = rc["version"]
                self.latest_bytes[pid] = body
                self.deleted.discard(pid)
                self.commits.setdefault(pid, []).append({
                    "version": rc["version"], "req_id": req_id,
                    "owner": rc.get("node_id"), "shard": rc.get("shard"),
                    "action": rc.get("action"), "ts": time.time()})
                self.history.append({"method": "PUT", "pid": pid,
                                     "req_id": req_id, "expected": 0,
                                     "sha": sha, "body": body, "receipt": rc})
            self.counters.inc("success_recreate")
            self.record({"op": "recreate", "worker": wid, "pid": pid,
                          "req_id": req_id, "expected": 0, "status": 200,
                          "version": rc["version"], "sha256": sha,
                          "owner": rc.get("node_id"),
                          "shard": rc.get("shard"), "outcome": "recreated"})
            return
        code = _error_code(resp)
        self.record({"op": "recreate", "pid": pid, "req_id": req_id,
                      "status": resp.status, "code": code,
                      "outcome": code})
        if resp.status == 409 and code == "VERSION_MISMATCH":
            # Someone recreated it first; resync state.
            cur_v = _current_from_error(resp)
            if cur_v is not None:
                with self.state_lock:
                    self.version[pid] = cur_v
                    self.deleted.discard(pid)
        else:
            self.add_violation(f"recreate {pid} unexpected {resp.status} {code}")

    def op_resubmit(self, wid: int, rng: random.Random) -> None:
        with self.state_lock:
            specs = list(self.history)
        if not specs:
            return
        spec = rng.choice(specs)
        headers = {"X-Request-Id": spec["req_id"],
                   "X-Expected-Version": str(spec["expected"])}
        if spec["method"] == "PUT":
            headers["X-Sha256"] = spec["sha"] or ""
            headers["Content-Type"] = "application/octet-stream"
        t0 = time.monotonic()
        try:
            resp = self.call(spec["method"],
                              f"/api/packages/{_enc(spec['pid'])}",
                              headers=headers, body=spec.get("body"),
                              timeout=self.timeout)
        except TransportError as exc:
            self.counters.inc("transport_errors")
            self.record({"op": "resubmit_error", "pid": spec["pid"],
                          "req_id": spec["req_id"], "error": str(exc)})
            return
        latency = round((time.monotonic() - t0) * 1000, 1)
        self.counters.inc("requests")
        if resp.status == 200:
            rc = resp.json()
            original = spec.get("receipt") or {}
            same = (rc.get("request_id") == original.get("request_id")
                    and rc.get("package_id") == original.get("package_id")
                    and rc.get("version") == original.get("version")
                    and rc.get("sha256") == original.get("sha256")
                    and rc.get("action") == original.get("action")
                    and rc.get("node_id") == original.get("node_id")
                    and rc.get("shard") == original.get("shard")
                    and rc.get("idempotent_replay") is True)
            self.counters.inc("replay")
            if same:
                self.counters.inc("replay_ok")
                outcome = "replay_original"
            else:
                self.counters.inc("replay_mismatch")
                self.add_violation(
                    f"resubmit {spec['req_id']} did not return original "
                    f"receipt: now={rc} orig={original}")
                outcome = "replay_mismatch"
            self.record({"op": "resubmit", "worker": wid,
                          "pid": spec["pid"], "req_id": spec["req_id"],
                          "method": spec["method"], "status": 200,
                          "version": rc.get("version"),
                          "owner": rc.get("node_id"),
                          "shard": rc.get("shard"), "latency_ms": latency,
                          "outcome": outcome})
        else:
            self.counters.inc("replay_mismatch")
            self.add_violation(f"resubmit {spec['req_id']} failed "
                               f"{resp.status}: {resp.body[:200]!r}")

    def op_read(self, wid: int, rng: random.Random) -> None:
        pid = rng.choice(self.all_ids)
        t0 = time.monotonic()
        resp: Optional[Response] = None
        last_exc: Optional[Exception] = None
        for attempt in range(4):
            try:
                resp = self.call("GET", f"/api/packages/{_enc(pid)}/blob")
            except TransportError as exc:
                last_exc = exc
                self.counters.inc("transport_errors")
                time.sleep(0.02 * (attempt + 1))
                continue
            if resp.status >= 500 and attempt < 3:
                # Transient server-side read crossing; retry the same read.
                time.sleep(0.02 * (attempt + 1) + rng.random() * 0.01)
                continue
            break
        latency = round((time.monotonic() - t0) * 1000, 1)
        self.counters.inc("requests")
        if resp is None:
            self.add_violation(f"read {pid} transport exhausted: {last_exc}")
            return
        if resp.status == 410 or (resp.status == 404 and _error_code(resp)
                                   in ("PACKAGE_DELETED", "PACKAGE_NOT_FOUND")):
            # A tombstone read must never resurrect payload bytes.
            self.counters.inc("read_deleted_ok")
            self.record({"op": "read", "worker": wid, "pid": pid,
                          "status": resp.status,
                          "code": _error_code(resp), "latency_ms": latency,
                          "outcome": "deleted_absent"})
            return
        if resp.status != 200:
            self.counters.inc("read_bad")
            self.add_violation(f"read {pid} status {resp.status} "
                               f"{resp.body[:160]!r}")
            return
        body = resp.body
        actual_sha = hashlib.sha256(body).hexdigest()
        header_sha = resp.header("X-Sha256")
        header_ver = resp.header("X-Pkg-Version")
        owner = resp.header("X-Owner-Node")
        shard = resp.header("X-Shard")
        # Authoritative read verification: the node serves the record's
        # digest header together with bytes it re-verified under the shard
        # lock, so comparing the computed digest to X-Sha256 is race-safe even
        # while other workers commit/delete concurrently.
        ok = header_sha == actual_sha
        if not ok:
            self.counters.inc("read_bad")
            self.add_violation(
                f"read-verify {pid} digest mismatch "
                f"header={header_sha} actual={actual_sha} ver={header_ver}")
            outcome = "verify_bad"
        else:
            self.counters.inc("read_ok")
            outcome = "verify_ok"
        self.record({"op": "read_verify", "worker": wid, "pid": pid,
                      "status": 200, "version": int(header_ver or 0),
                      "sha256": actual_sha, "size": len(body),
                      "owner": owner, "shard": shard,
                      "latency_ms": latency, "outcome": outcome})

    # --------------------------------------------------------------- audit
    def run_audit(self, full: bool = False) -> Dict[str, Any]:
        audit: Dict[str, Dict[str, Any]] = {}
        for pid in self.all_ids:
            try:
                meta = self.call("GET", f"/api/packages/{_enc(pid)}")
            except TransportError:
                continue
            if meta.status != 200:
                continue
            data = meta.json().get("package", {})
            meta_payload = meta.json()
            entry = {
                "version": data.get("version"),
                "sha256": data.get("sha256"),
                "size": data.get("size"),
                "status": data.get("status"),
                "owner": meta_payload.get("owner_node"),
                "shard": meta_payload.get("shard"),
                "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                            time.gmtime()),
            }
            if full and entry["status"] == "live":
                try:
                    blob = self.call("GET", f"/api/packages/{_enc(pid)}/blob")
                except TransportError as exc:
                    entry["blob_ok"] = False
                    entry["blob_error"] = f"transport: {exc}"
                    self.add_violation(f"full audit {pid} blob transport {exc}")
                    audit[pid] = entry
                    continue
                if blob.status != 200:
                    if blob.status == 410 and _error_code(blob) == "PACKAGE_DELETED":
                        # Meta said live but a concurrent delete committed in
                        # between; confirm the tombstone and treat as a valid
                        # transition rather than a verification failure.
                        try:
                            re_meta = self.call("GET",
                                                f"/api/packages/{_enc(pid)}")
                            re_rec = re_meta.json().get("package", {}) if re_meta.status == 200 else {}
                        except TransportError:
                            re_rec = {}
                        entry["status"] = re_rec.get("status", "deleted")
                        entry["concurrently_deleted"] = True
                        entry["blob_ok"] = True
                    else:
                        entry["blob_ok"] = False
                        entry["blob_error"] = f"HTTP {blob.status}"
                        self.add_violation(
                            f"full audit {pid} blob HTTP {blob.status} "
                            f"{blob.body[:120]!r}")
                else:
                    actual = hashlib.sha256(blob.body).hexdigest()
                    header_sha = blob.header("X-Sha256")
                    header_ver = blob.header("X-Pkg-Version")
                    # Response headers are produced with the served record, so
                    # verifying bytes against X-Sha256 is race-safe.
                    entry["blob_sha256"] = actual
                    entry["blob_version"] = int(header_ver or 0)
                    entry["blob_ok"] = (header_sha == actual)
                    if not entry["blob_ok"]:
                        self.add_violation(
                            f"full audit {pid} blob digest bad "
                            f"header={header_sha} actual={actual}")
                    with self.state_lock:
                        expected = self.latest_bytes.get(pid)
                    # Best-effort correlation with this process's last write;
                    # concurrent workers may already have advanced the package.
                    entry["matches_last_write"] = (
                        expected is None or blob.body == expected)
            audit[pid] = entry
        with self.audit_lock:
            self.audit = audit
            self.audit_at = entry.get("checked_at") if audit else None
        return audit

    def audit_loop(self) -> None:
        while not self.stop_event.wait(10.0):
            try:
                self.run_audit(full=False)
            except Exception as exc:  # noqa: BLE001
                sys.stderr.write(f"[loadgen] audit loop: {exc!r}\n")

    # ------------------------------------------------------------- self check
    def verify_anchors(self) -> Dict[str, Any]:
        results = []
        all_ok = True
        for spec in self.anchor_specs:
            body = _unb64(spec["body_b64"]) if spec.get("body_b64") else None
            headers = {"X-Request-Id": spec["req_id"],
                       "X-Expected-Version": str(spec["expected"])}
            if spec["method"] == "PUT":
                headers["X-Sha256"] = spec.get("sha") or ""
                headers["Content-Type"] = "application/octet-stream"
            try:
                resp = self.call(spec["method"],
                                 f"/api/packages/{_enc(spec['pid'])}",
                                 headers=headers, body=body, timeout=30)
            except TransportError as exc:
                all_ok = False
                results.append({"req_id": spec["req_id"], "pid": spec["pid"],
                                "ok": False, "error": str(exc)})
                continue
            ok = resp.status == 200
            detail: Dict[str, Any] = {"req_id": spec["req_id"],
                                      "pid": spec["pid"],
                                      "kind": spec["kind"],
                                      "http_status": resp.status}
            if ok:
                rc = resp.json()
                orig = spec.get("receipt") or {}
                fields = ("request_id", "package_id", "action", "version",
                          "expected_version", "sha256", "size", "node_id",
                          "shard")
                diffs = {f: (rc.get(f), orig.get(f)) for f in fields
                         if rc.get(f) != orig.get(f)}
                replay_flag = rc.get("idempotent_replay") is True
                detail["replay_flag"] = replay_flag
                detail["current_owner_header"] = resp.header("X-Owner-Node")
                if diffs or not replay_flag:
                    ok = False
                    detail["diffs"] = {k: {"now": a, "original": b}
                                       for k, (a, b) in diffs.items()}
            else:
                detail["body"] = resp.body[:300].decode("utf-8", "replace")
            detail["ok"] = ok
            all_ok = all_ok and ok
            results.append(detail)
            self.record({"op": "anchor_verify", "pid": spec["pid"],
                          "req_id": spec["req_id"], "status": resp.status,
                          "outcome": "ok" if ok else "anchor_mismatch"})
        return {"ok": all_ok, "checked": len(results), "results": results}

    def self_check(self) -> Dict[str, Any]:
        checks: List[Dict[str, Any]] = []

        anchor_report = self.verify_anchors()
        checks.append({"name": "old_request_ids_return_original_receipts",
                       "ok": anchor_report["ok"],
                       "detail": f"{anchor_report['checked']} anchor/lifecycle "
                                 f"requests replayed"})

        audit = self.run_audit(full=True)
        bad_blobs = [pid for pid, e in audit.items()
                     if e.get("status") == "live" and e.get("blob_ok") is False]
        checks.append({"name": "all_live_blobs_sha256_verified",
                       "ok": not bad_blobs,
                       "detail": f"bad={bad_blobs[:10]} "
                                 f"scanned={len(audit)}"})

        monotonic_bad: List[str] = []
        double_win: List[str] = []
        with self.state_lock:
            for pid, commits in self.commits.items():
                versions = [c["version"] for c in commits]
                if len(versions) != len(set(versions)):
                    double_win.append(pid)
                if sorted(versions) != list(range(1, len(versions) + 1)):
                    monotonic_bad.append(
                        f"{pid}:{versions}")
        checks.append({"name": "committed_versions_unique_and_monotonic",
                       "ok": not double_win and not monotonic_bad,
                       "detail": f"double_win={double_win[:10]} "
                                 f"regress={monotonic_bad[:10]} "
                                 f"packages={len(self.commits)}"})

        counters = self.counters.snapshot()
        infra_ok = counters.get("infra_exhausted", 0) == 0
        checks.append({"name": "no_legal_request_infra_failure",
                       "ok": infra_ok and not self.violations,
                       "detail": {"infra_exhausted":
                                  counters.get("infra_exhausted", 0),
                                  "violations": list(self.violations)[-20:],
                                  "counters": counters}})
        replay_ok = counters.get("replay_mismatch", 0) == 0
        checks.append({"name": "idempotent_replays_match_originals",
                       "ok": replay_ok,
                       "detail": {"replay_ok": counters.get("replay_ok", 0),
                                  "replay_mismatch":
                                      counters.get("replay_mismatch", 0)}})
        overall = all(c["ok"] for c in checks)
        return {"ok": overall, "run_id": self.run_id,
                "elapsed_seconds": round(time.time() - self.started_at, 1),
                "counters": counters, "checks": checks,
                "violations": list(self.violations)[-50:],
                "anchor_report": anchor_report}

    # ------------------------------------------------------------- status
    def status_snapshot(self) -> Dict[str, Any]:
        counters = self.counters.snapshot()
        now = time.time()
        total = counters.get("requests", 0)
        dt = now - self._rate_snapshot[0]
        if dt >= 1.0:
            self.rate_per_sec = round((total - self._rate_snapshot[1]) / dt, 1)
            self._rate_snapshot = (now, total)
        with self.audit_lock:
            audit_count = len(self.audit)
            audit_at = self.audit_at
        return {
            "ok": True, "service": "loadgen", "run_id": self.run_id,
            "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                        time.gmtime(self.started_at)),
            "elapsed_seconds": round(time.time() - self.started_at, 1),
            "workers": self.workers, "pool_size": self.pool_size,
            "duration_seconds": self.duration,
            "warmup_done": self.warmup_done,
            "rate_per_sec": self.rate_per_sec,
            "counters": counters,
            "violations": list(self.violations)[-20:],
            "violation_count": len(self.violations),
            "audit_count": audit_count, "audit_at": audit_at,
            "anchor_count": len(self.anchor_specs),
            "base_url": self.base_url,
        }

    # --------------------------------------------------------------- run
    def run(self) -> int:
        signal.signal(signal.SIGTERM, lambda *_: self.stop_event.set())
        signal.signal(signal.SIGINT, lambda *_: self.stop_event.set())
        self.warmup()
        audit_thread = threading.Thread(target=self.audit_loop,
                                        name="audit", daemon=True)
        audit_thread.start()
        status_server = build_status_server(self)
        status_thread = threading.Thread(
            target=status_server.serve_forever, name="status-http", daemon=True)
        status_thread.start()
        sys.stderr.write(f"[loadgen] status API on :{self.status_port}\n")

        if self.duration > 0:
            timer = threading.Timer(self.duration, self.stop_event.set)
            timer.daemon = True
            timer.start()

        threads = [threading.Thread(target=self.worker_loop,
                                    args=(w,), name=f"worker-{w}", daemon=True)
                   for w in range(self.workers)]
        for t in threads:
            t.start()
        try:
            while not self.stop_event.wait(0.5):
                pass
        finally:
            self.stop_event.set()
            for t in threads:
                t.join(timeout=5)
            try:
                self._log_fh.close()
            except Exception:
                pass
            summary = self.status_snapshot()
            summary["final"] = True
            try:
                with open(os.path.join(self.data_dir, "summary.json"),
                          "w", encoding="utf-8") as fh:
                    json.dump(summary, fh, ensure_ascii=False, indent=2)
            except OSError:
                pass
            status_server.shutdown()
        sys.stderr.write("[loadgen] stopped\n")
        return 0


class StatusHandler(BaseHTTPRequestHandler):
    server_version = "EdgeHashLoadGen/1.0"
    gen: LoadGen

    def log_message(self, fmt: str, *args: Any) -> None:
        if os.environ.get("LOG_HTTP", "0") == "1":
            sys.stderr.write("[loadgen-status] " + fmt % args + "\n")

    def _json(self, status: int, payload: Any) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802
        try:
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)
            if path in ("/healthz", "/health"):
                self._json(200, {"ok": True, "service": "loadgen",
                                 "warmup_done": self.gen.warmup_done})
            elif path == "/status":
                self._json(200, self.gen.status_snapshot())
            elif path == "/summary":
                self._json(200, self.gen.status_snapshot())
            elif path == "/audit":
                with self.gen.audit_lock:
                    audit = dict(self.gen.audit)
                self._json(200, {"ok": True, "audit_at": self.gen.audit_at,
                                 "audit": audit,
                                 "violations": list(self.gen.violations)[-50:],
                                 "counters": self.gen.counters.snapshot()})
            elif path == "/receipts":
                limit = int(qs.get("limit", ["200"])[0])
                pid = qs.get("pkg", [None])[0]
                with self.gen.events_lock:
                    events = list(self.gen.events)
                if pid:
                    events = [e for e in events if e.get("pid") == pid]
                self._json(200, {"ok": True,
                                 "events": list(reversed(events[-limit:]))})
            elif path == "/verify-anchors":
                self._json(200, self.gen.verify_anchors())
            else:
                self._json(404, {"ok": False, "error":
                                  {"code": "NOT_FOUND", "message": path}})
        except Exception as exc:  # noqa: BLE001
            self._json(500, {"ok": False, "error":
                              {"code": "INTERNAL", "message": str(exc)}})

    def do_POST(self) -> None:  # noqa: N802
        try:
            path = urlparse(self.path).path
            length = int(self.headers.get("Content-Length") or 0)
            body_raw = self.rfile.read(length) if length else b""
            if path == "/audit/run":
                full = True
                if body_raw:
                    try:
                        full = bool(json.loads(body_raw.decode("utf-8")).get(
                            "full", True))
                    except (json.JSONDecodeError, AttributeError):
                        full = True
                audit = self.gen.run_audit(full=full)
                self._json(200, {"ok": True, "audit": audit,
                                  "violations": list(self.gen.violations)[-50:],
                                  "counters": self.gen.counters.snapshot()})
            elif path == "/verify-anchors":
                self._json(200, self.gen.verify_anchors())
            elif path == "/verify":
                report = self.gen.self_check()
                self._json(200 if report["ok"] else 409, report)
            else:
                self._json(404, {"ok": False, "error":
                                  {"code": "NOT_FOUND", "message": path}})
        except Exception as exc:  # noqa: BLE001
            self._json(500, {"ok": False, "error":
                              {"code": "INTERNAL", "message": str(exc)}})


def build_status_server(gen: LoadGen) -> BurstThreadingHTTPServer:
    server = BurstThreadingHTTPServer(("0.0.0.0", gen.status_port),
                                      StatusHandler)
    StatusHandler.gen = gen  # type: ignore[attr-defined]
    return server


def _enc(pid: str) -> str:
    from urllib.parse import quote
    return quote(pid, safe="")


def _b64(data: bytes) -> str:
    import base64
    return base64.b64encode(data).decode("ascii")


def _unb64(value: Optional[str]) -> Optional[bytes]:
    import base64
    if not value:
        return None
    return base64.b64decode(value)


def _error_code(resp: Response) -> Optional[str]:
    try:
        data = resp.json()
        return (data.get("error") or {}).get("code")
    except Exception:
        return None


def _error_status(resp: Response) -> Optional[str]:
    try:
        return (resp.json().get("error") or {}).get("current_status")
    except Exception:
        return None


def _current_from_error(resp: Response) -> Optional[int]:
    try:
        return int((resp.json().get("error") or {}).get("current_version"))
    except (TypeError, ValueError):
        return None


def conflict_backoff(attempt: int, rng: random.Random) -> None:
    """Jittered linear backoff so contended workers do not spin in sync."""
    time.sleep(min(0.25, 0.004 * (attempt + 1)) + rng.random() * 0.012)


def main() -> int:
    gen = LoadGen()
    return gen.run()


if __name__ == "__main__":
    raise SystemExit(main())
