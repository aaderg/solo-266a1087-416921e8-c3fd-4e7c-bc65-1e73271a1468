"""Durable per-node shard storage.

Each storage node owns an independent volume laid out as::

    <data_dir>/
      node.json
      shards/<shard_id>/
        shard.json          # identity / last migration marker
        packages.json       # {package_id: package_record}
        reqlog.json         # {request_id: idempotency_record}
        blobs/<enc(pid)>.bin  # raw package bytes for live packages

Correctness properties implemented here:

* Every mutating operation takes the per-shard lock and performs the
  request-id check and expected-version compare-and-swap atomically, so two
  concurrent same-version writers can never both win.
* Request ids are idempotency keys.  Equal id + equal canonical parameters
  return the *original* receipt; equal id with different parameters is a
  hard conflict and state is untouched.
* ``expected_version == 0`` means create-only or recreate-after-delete.
  A deleted package keeps its last content version as a tombstone; the
  recreated package gets ``last_version + 1`` (version numbers never retreat).
* SHA-256 of the received binary is verified before any state advance.
* A shard fence drains in-flight mutations and rejects new ones while a
  migration snapshot is taken.
* Export/import move the complete shard state (records, blobs, request log),
  which is what makes old request numbers remain valid after a node is
  decommissioned.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import tempfile
import threading
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

from . import ring
from .httputil import iso_now, now_ms


class StoreError(Exception):
    def __init__(self, status: int, code: str, message: str,
                 extra: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.extra = extra or {}

    def to_payload(self) -> Dict[str, Any]:
        payload = {"ok": False, "error": {"code": self.code,
                                          "message": self.message}}
        payload["error"].update(self.extra)
        return payload


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def enc_name(package_id: str) -> str:
    """Safe reversible filename for arbitrary package ids."""
    return quote(package_id, safe="")


def fingerprint(op: str, package_id: str, expected_version: int,
                digest: str, size: int) -> str:
    material = ring.canonical_json({
        "op": op,
        "pkg": package_id,
        "expected_version": expected_version,
        "sha256": digest,
        "size": size,
    })
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _atomic_write_bytes(path: str, data: bytes) -> None:
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".tmp-", suffix=".part")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _atomic_write_json(path: str, value: Any) -> None:
    _atomic_write_bytes(
        path,
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8"),
    )


def _read_json(path: str, default: Any) -> Any:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        return default
    except (json.JSONDecodeError, OSError):
        # A corrupted file must not silently look empty; surface it.
        raise


class NodeStore:
    def __init__(self, data_dir: str, node_id: str):
        self.data_dir = os.path.abspath(data_dir)
        self.node_id = node_id
        self.shards_dir = os.path.join(self.data_dir, "shards")
        os.makedirs(self.shards_dir, exist_ok=True)
        self._locks_guard = threading.Lock()
        self._shard_locks: Dict[int, threading.Lock] = {}
        # shard_id -> migration id currently holding the fence
        self.fenced: Dict[int, str] = {}
        self.started_at = iso_now()
        _atomic_write_json(
            os.path.join(self.data_dir, "node.json"),
            {"node_id": node_id, "data_dir": self.data_dir,
             "started_at": self.started_at},
        )

    # ------------------------------------------------------------------ paths
    def shard_dir(self, shard: int) -> str:
        return os.path.join(self.shards_dir, str(shard))

    def _packages_path(self, shard: int) -> str:
        return os.path.join(self.shard_dir(shard), "packages.json")

    def _reqlog_path(self, shard: int) -> str:
        return os.path.join(self.shard_dir(shard), "reqlog.json")

    def _blob_path(self, shard: int, package_id: str) -> str:
        return os.path.join(self.shard_dir(shard), "blobs",
                            enc_name(package_id) + ".bin")

    def shard_lock(self, shard: int) -> threading.Lock:
        with self._locks_guard:
            lock = self._shard_locks.get(shard)
            if lock is None:
                lock = threading.Lock()
                self._shard_locks[shard] = lock
            return lock

    # ------------------------------------------------------------- json state
    def _load_packages(self, shard: int) -> Dict[str, Dict[str, Any]]:
        return _read_json(self._packages_path(shard), {})

    def _save_packages(self, shard: int, packages: Dict[str, Dict[str, Any]]) -> None:
        _atomic_write_json(self._packages_path(shard), packages)

    def _load_reqlog(self, shard: int) -> Dict[str, Dict[str, Any]]:
        return _read_json(self._reqlog_path(shard), {})

    def _save_reqlog(self, shard: int, reqlog: Dict[str, Dict[str, Any]]) -> None:
        _atomic_write_json(self._reqlog_path(shard), reqlog)

    # --------------------------------------------------------------- health
    def stats(self) -> Dict[str, Any]:
        shards_out: List[Dict[str, Any]] = []
        live_total = deleted_total = req_total = bytes_total = 0
        if os.path.isdir(self.shards_dir):
            for name in sorted(os.listdir(self.shards_dir), key=lambda n: (len(n), n)):
                path = os.path.join(self.shards_dir, name)
                if not os.path.isdir(path) or not name.isdigit():
                    continue
                shard = int(name)
                packages = self._load_packages(shard)
                reqlog = self._load_reqlog(shard)
                live = [p for p in packages.values() if p.get("status") == "live"]
                deleted = [p for p in packages.values() if p.get("status") == "deleted"]
                blob_bytes = 0
                for rec in live:
                    blob_path = self._blob_path(shard, rec["id"])
                    try:
                        blob_bytes += os.path.getsize(blob_path)
                    except OSError:
                        pass
                live_total += len(live)
                deleted_total += len(deleted)
                req_total += len(reqlog)
                bytes_total += blob_bytes
                shards_out.append({
                    "shard": shard,
                    "live_packages": len(live),
                    "deleted_packages": len(deleted),
                    "request_records": len(reqlog),
                    "bytes": blob_bytes,
                    "fenced": self.fenced.get(shard),
                })
        return {
            "node_id": self.node_id,
            "ok": True,
            "started_at": self.started_at,
            "uptime_seconds": int(now_ms() / 1000 -
                                  _iso_to_epoch(self.started_at)),
            "shard_count": len(shards_out),
            "live_packages": live_total,
            "deleted_packages": deleted_total,
            "request_records": req_total,
            "bytes_live": bytes_total,
            "shards": shards_out,
        }

    def list_packages(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        if not os.path.isdir(self.shards_dir):
            return out
        for name in os.listdir(self.shards_dir):
            path = os.path.join(self.shards_dir, name)
            if not (os.path.isdir(path) and name.isdigit()):
                continue
            shard = int(name)
            for rec in self._load_packages(shard).values():
                item = dict(rec)
                item.setdefault("node_id", self.node_id)
                out.append(item)
        out.sort(key=lambda r: r.get("id", ""))
        return out

    # ------------------------------------------------------------- operations
    def _replay_or_conflict(self, shard: int, reqlog: Dict[str, Dict[str, Any]],
                            req_id: str, fp: str) -> Optional[Dict[str, Any]]:
        existing = reqlog.get(req_id)
        if existing is None:
            return None
        if existing.get("fingerprint") == fp:
            receipt = dict(existing["receipt"])
            receipt["idempotent_replay"] = True
            receipt["replayed_at"] = iso_now()
            return receipt
        raise StoreError(
            409, "REQUEST_ID_CONFLICT",
            f"request id {req_id} was already used with different parameters",
            {"request_id": req_id,
             "original_fingerprint": existing.get("fingerprint")},
        )

    def put_package(self, shard: int, package_id: str, body: bytes,
                    claimed_sha: Optional[str], req_id: str,
                    expected_version: int) -> Tuple[int, Dict[str, Any]]:
        """Conditional binary write. Returns ``(http_status, receipt)``."""
        if not req_id:
            raise StoreError(400, "MISSING_REQUEST_ID",
                              "X-Request-Id header is required")
        if expected_version is None or expected_version < 0:
            raise StoreError(400, "INVALID_EXPECTED_VERSION",
                             "X-Expected-Version must be a non-negative integer")
        actual_sha = sha256_hex(body)
        if not claimed_sha:
            raise StoreError(400, "MISSING_SHA256",
                              "X-Sha256 header with the package digest is required")
        claimed_norm = claimed_sha.strip().lower()
        if not _is_hex64(claimed_norm):
            raise StoreError(400, "BAD_SHA256",
                              "X-Sha256 must be a 64-character hexadecimal digest")
        if claimed_norm != actual_sha:
            # Bad digest: reject before touching any state or request log.
            raise StoreError(
                422, "BAD_SHA256",
                "binary package SHA-256 does not match the claimed digest",
                {"claimed_sha256": claimed_norm, "actual_sha256": actual_sha,
                 "size": len(body)},
            )

        lock = self.shard_lock(shard)
        with lock:
            if shard in self.fenced:
                raise StoreError(
                    503, "SHARD_FENCED",
                    f"shard {shard} is frozen for migration "
                    f"({self.fenced[shard]})",
                    {"shard": shard, "migration_id": self.fenced[shard]},
                )

            packages = self._load_packages(shard)
            reqlog = self._load_reqlog(shard)
            fp = fingerprint("put", package_id, expected_version,
                              actual_sha, len(body))
            replay = self._replay_or_conflict(shard, reqlog, req_id, fp)
            if replay is not None:
                return 200, replay

            record = packages.get(package_id)
            current_version = record["version"] if record else 0
            current_status = record.get("status", "absent") if record else "absent"

            if expected_version == 0:
                if record is None:
                    new_version = 1
                    action = "created"
                elif record.get("status") == "deleted":
                    # Recreate after delete: continue above the pre-delete version.
                    new_version = record["version"] + 1
                    action = "recreated"
                else:
                    raise StoreError(
                        409, "VERSION_MISMATCH",
                        "expected version 0 only allows create or "
                        "recreate-after-delete, but the package is live",
                        {"package_id": package_id,
                         "expected_version": 0,
                         "current_version": current_version,
                         "current_status": "live"},
                    )
            else:
                if record is None or record.get("status") != "live":
                    raise StoreError(
                        409, "VERSION_MISMATCH",
                        "expected version does not match current package version",
                        {"package_id": package_id,
                         "expected_version": expected_version,
                         "current_version": current_version,
                         "current_status": current_status},
                    )
                if record["version"] != expected_version:
                    raise StoreError(
                        409, "VERSION_MISMATCH",
                        "concurrent conditional update lost the version race",
                        {"package_id": package_id,
                         "expected_version": expected_version,
                         "current_version": current_version,
                         "current_status": "live"},
                    )
                new_version = expected_version + 1
                action = "updated"

            # Persist blob first, then the metadata record, then idempotency.
            blob_path = self._blob_path(shard, package_id)
            os.makedirs(os.path.dirname(blob_path), exist_ok=True)
            _atomic_write_bytes(blob_path, body)

            now = iso_now()
            new_record = {
                "id": package_id,
                "shard": shard,
                "node_id": self.node_id,
                "status": "live",
                "version": new_version,
                "sha256": actual_sha,
                "size": len(body),
                "created_at": record["created_at"] if record else now,
                "updated_at": now,
                "last_request_id": req_id,
                "last_action": action,
            }
            packages[package_id] = new_record
            self._save_packages(shard, packages)

            receipt = {
                "ok": True,
                "request_id": req_id,
                "package_id": package_id,
                "shard": shard,
                "node_id": self.node_id,
                "action": action,
                "version": new_version,
                "expected_version": expected_version,
                "sha256": actual_sha,
                "size": len(body),
                "idempotent_replay": False,
                "server_time": now,
            }
            reqlog[req_id] = {
                "request_id": req_id,
                "fingerprint": fp,
                "op": "put",
                "package_id": package_id,
                "params": {
                    "expected_version": expected_version,
                    "sha256": actual_sha,
                    "size": len(body),
                },
                "receipt": receipt,
                "created_at": now,
            }
            self._save_reqlog(shard, reqlog)
            return 200, receipt

    def delete_package(self, shard: int, package_id: str, req_id: str,
                       expected_version: int) -> Tuple[int, Dict[str, Any]]:
        if not req_id:
            raise StoreError(400, "MISSING_REQUEST_ID",
                              "X-Request-Id header is required")
        if expected_version is None or expected_version <= 0:
            raise StoreError(400, "INVALID_EXPECTED_VERSION",
                              "delete requires the current positive version")
        lock = self.shard_lock(shard)
        with lock:
            if shard in self.fenced:
                raise StoreError(
                    503, "SHARD_FENCED",
                    f"shard {shard} is frozen for migration "
                    f"({self.fenced[shard]})",
                    {"shard": shard, "migration_id": self.fenced[shard]},
                )
            packages = self._load_packages(shard)
            reqlog = self._load_reqlog(shard)
            fp = fingerprint("delete", package_id, expected_version, "", 0)
            replay = self._replay_or_conflict(shard, reqlog, req_id, fp)
            if replay is not None:
                return 200, replay

            record = packages.get(package_id)
            current_version = record["version"] if record else 0
            current_status = record.get("status", "absent") if record else "absent"
            if record is None or record.get("status") != "live":
                raise StoreError(
                    409, "VERSION_MISMATCH",
                    "cannot delete: package is not live",
                    {"package_id": package_id,
                     "expected_version": expected_version,
                     "current_version": current_version,
                     "current_status": current_status},
                )
            if record["version"] != expected_version:
                raise StoreError(
                    409, "VERSION_MISMATCH",
                    "conditional delete lost the version race",
                    {"package_id": package_id,
                     "expected_version": expected_version,
                     "current_version": current_version,
                     "current_status": "live"},
                )

            # Remove payload bytes; keep a tombstone carrying the last version
            # so a later expected=0 recreate continues the version sequence.
            blob_path = self._blob_path(shard, package_id)
            try:
                os.unlink(blob_path)
            except FileNotFoundError:
                pass

            now = iso_now()
            record["status"] = "deleted"
            record["deleted_at"] = now
            record["delete_request_id"] = req_id
            record["updated_at"] = now
            record["last_request_id"] = req_id
            record["last_action"] = "deleted"
            packages[package_id] = record
            self._save_packages(shard, packages)

            receipt = {
                "ok": True,
                "request_id": req_id,
                "package_id": package_id,
                "shard": shard,
                "node_id": self.node_id,
                "action": "deleted",
                "version": record["version"],  # last content version
                "expected_version": expected_version,
                "sha256": record.get("sha256"),
                "size": record.get("size"),
                "idempotent_replay": False,
                "server_time": now,
            }
            reqlog[req_id] = {
                "request_id": req_id,
                "fingerprint": fp,
                "op": "delete",
                "package_id": package_id,
                "params": {"expected_version": expected_version},
                "receipt": receipt,
                "created_at": now,
            }
            self._save_reqlog(shard, reqlog)
            return 200, receipt

    def get_record(self, shard: int, package_id: str) -> Dict[str, Any]:
        packages = self._load_packages(shard)
        record = packages.get(package_id)
        if record is None:
            raise StoreError(404, "PACKAGE_NOT_FOUND",
                              f"package {package_id} does not exist")
        return dict(record)

    def get_blob(self, shard: int, package_id: str) -> Tuple[Dict[str, Any], bytes]:
        # Serialize the metadata+payload read against mutations, which hold
        # the same shard lock across blob replace/unlink and the packages.json
        # update.  Without this a reader could observe a live record together
        # with the post-delete missing blob or the post-update new bytes.
        lock = self.shard_lock(shard)
        with lock:
            record = self.get_record(shard, package_id)
            if record.get("status") != "live":
                raise StoreError(
                    410, "PACKAGE_DELETED",
                    f"package {package_id} was deleted; tombstones are retained "
                    "for version continuity but no payload is served",
                    {"package_id": package_id, "version": record.get("version"),
                     "deleted_at": record.get("deleted_at")},
                )
            path = self._blob_path(shard, package_id)
            try:
                with open(path, "rb") as handle:
                    body = handle.read()
            except FileNotFoundError:
                raise StoreError(500, "BLOB_MISSING",
                                  "metadata exists but binary payload is missing")
            if sha256_hex(body) != record.get("sha256"):
                raise StoreError(500, "BLOB_CORRUPT",
                                  "stored binary failed SHA-256 verification")
            return record, body

    # ------------------------------------------------------------- migration
    def fence_shard(self, shard: int, migration_id: str) -> Dict[str, Any]:
        lock = self.shard_lock(shard)
        with lock:
            # Acquiring the same lock as mutations drains every in-flight
            # write before the fence becomes visible to new operations.
            self.fenced[shard] = migration_id
            os.makedirs(self.shard_dir(shard), exist_ok=True)
            _atomic_write_json(
                os.path.join(self.shard_dir(shard), "fence.json"),
                {"shard": shard, "migration_id": migration_id,
                 "fenced_at": iso_now()},
            )
        return {"ok": True, "shard": shard, "fenced": True,
                "migration_id": migration_id, "node_id": self.node_id}

    def unfence_shard(self, shard: int, migration_id: Optional[str] = None) -> Dict[str, Any]:
        lock = self.shard_lock(shard)
        with lock:
            current = self.fenced.get(shard)
            if migration_id is not None and current is not None and current != migration_id:
                raise StoreError(409, "FENCE_MISMATCH",
                                  f"shard {shard} is fenced by {current}")
            self.fenced.pop(shard, None)
            try:
                os.unlink(os.path.join(self.shard_dir(shard), "fence.json"))
            except FileNotFoundError:
                pass
        return {"ok": True, "shard": shard, "fenced": False}

    def export_shard(self, shard: int) -> Dict[str, Any]:
        """Consistent snapshot of a fenced shard, including request log."""
        lock = self.shard_lock(shard)
        with lock:
            packages = self._load_packages(shard)
            reqlog = self._load_reqlog(shard)
            blobs: Dict[str, str] = {}
            live_bytes = 0
            for pid, record in packages.items():
                if record.get("status") == "live":
                    try:
                        with open(self._blob_path(shard, pid), "rb") as handle:
                            data = handle.read()
                    except FileNotFoundError:
                        raise StoreError(500, "BLOB_MISSING",
                                          f"blob for {pid} missing during export")
                    if sha256_hex(data) != record.get("sha256"):
                        raise StoreError(500, "BLOB_CORRUPT",
                                          f"blob for {pid} failed digest check")
                    blobs[pid] = base64.b64encode(data).decode("ascii")
                    live_bytes += len(data)
            bundle = {
                "format": "edgehash-shard-bundle/1",
                "node_id": self.node_id,
                "shard": shard,
                "exported_at": iso_now(),
                "packages": packages,
                "reqlog": reqlog,
                "blobs_b64": blobs,
                "manifest": {
                    "package_records": len(packages),
                    "live_packages": sum(1 for p in packages.values()
                                         if p.get("status") == "live"),
                    "deleted_packages": sum(1 for p in packages.values()
                                             if p.get("status") == "deleted"),
                    "request_records": len(reqlog),
                    "live_bytes": live_bytes,
                },
            }
            return bundle

    def import_shard(self, shard: int, migration_id: str,
                      bundle: Dict[str, Any]) -> Dict[str, Any]:
        if bundle.get("shard") != shard:
            raise StoreError(400, "BUNDLE_SHARD_MISMATCH",
                             f"bundle shard {bundle.get('shard')} != {shard}")
        if bundle.get("format") != "edgehash-shard-bundle/1":
            raise StoreError(400, "BUNDLE_FORMAT_UNSUPPORTED",
                             "unsupported migration bundle format")
        lock = self.shard_lock(shard)
        with lock:
            staging = os.path.join(self.shards_dir,
                                   f".staging-{shard}-{migration_id}")
            if os.path.exists(staging):
                shutil.rmtree(staging, ignore_errors=True)
            os.makedirs(staging, exist_ok=True)
            try:
                _atomic_write_json(os.path.join(staging, "shard.json"), {
                    "shard": shard, "node_id": self.node_id,
                    "migration_id": migration_id,
                    "source_node_id": bundle.get("node_id"),
                    "imported_at": iso_now(),
                })
                _atomic_write_json(os.path.join(staging, "packages.json"),
                                   bundle.get("packages", {}))
                _atomic_write_json(os.path.join(staging, "reqlog.json"),
                                   bundle.get("reqlog", {}))
                blob_dir = os.path.join(staging, "blobs")
                os.makedirs(blob_dir, exist_ok=True)
                live_bytes = 0
                packages = bundle.get("packages", {})
                for pid, b64 in bundle.get("blobs_b64", {}).items():
                    record = packages.get(pid)
                    if record is None or record.get("status") != "live":
                        raise StoreError(400, "BUNDLE_INTEGRITY",
                                          f"blob for unknown/live mismatch {pid}")
                    data = base64.b64decode(b64, validate=True)
                    if sha256_hex(data) != record.get("sha256"):
                        raise StoreError(422, "BUNDLE_DIGEST_MISMATCH",
                                          f"imported blob {pid} digest mismatch")
                    if len(data) != record.get("size"):
                        raise StoreError(422, "BUNDLE_SIZE_MISMATCH",
                                         f"imported blob {pid} size mismatch")
                    _atomic_write_bytes(
                        os.path.join(blob_dir, enc_name(pid) + ".bin"), data)
                    live_bytes += len(data)

                manifest = bundle.get("manifest", {})
                if manifest.get("live_bytes") not in (None, live_bytes):
                    if int(manifest["live_bytes"]) != live_bytes:
                        raise StoreError(409, "BUNDLE_MANIFEST_MISMATCH",
                                          "byte count differs from manifest")

                target = self.shard_dir(shard)
                backup = os.path.join(self.shards_dir,
                                      f".old-{shard}-{migration_id}")
                had_target = os.path.isdir(target)
                if had_target:
                    if os.path.exists(backup):
                        shutil.rmtree(backup, ignore_errors=True)
                    os.rename(target, backup)
                try:
                    os.rename(staging, target)
                except BaseException:
                    if had_target and os.path.isdir(backup):
                        os.rename(backup, target)
                    raise
                if had_target:
                    shutil.rmtree(backup, ignore_errors=True)
            except StoreError:
                shutil.rmtree(staging, ignore_errors=True)
                raise
            except Exception as exc:  # noqa: BLE001
                shutil.rmtree(staging, ignore_errors=True)
                raise StoreError(500, "IMPORT_FAILED", str(exc)) from exc

            self.fenced.pop(shard, None)
            return {
                "ok": True, "shard": shard, "migration_id": migration_id,
                "node_id": self.node_id,
                "manifest": {
                    "package_records": len(packages),
                    "live_packages": sum(1 for p in packages.values()
                                         if p.get("status") == "live"),
                    "deleted_packages": sum(1 for p in packages.values()
                                            if p.get("status") == "deleted"),
                    "request_records": len(bundle.get("reqlog", {})),
                    "live_bytes": live_bytes,
                },
            }

    def commit_move(self, shard: int, migration_id: str) -> Dict[str, Any]:
        """Source side of a completed cutover: remove the moved shard copy."""
        lock = self.shard_lock(shard)
        with lock:
            target = self.shard_dir(shard)
            shutil.rmtree(target, ignore_errors=True)
            self.fenced.pop(shard, None)
        return {"ok": True, "shard": shard, "committed": True,
                "migration_id": migration_id, "node_id": self.node_id}

    def discard_import(self, shard: int, migration_id: str) -> Dict[str, Any]:
        """Target-side rollback: drop a shard import that never cut over."""
        lock = self.shard_lock(shard)
        with lock:
            target = self.shard_dir(shard)
            marker = os.path.join(target, "shard.json")
            keep = True
            if os.path.exists(marker):
                try:
                    meta = _read_json(marker, {})
                    keep = meta.get("migration_id") == migration_id
                except Exception:
                    keep = False
            if keep and os.path.isdir(target):
                shutil.rmtree(target, ignore_errors=True)
            staging = os.path.join(self.shards_dir,
                                   f".staging-{shard}-{migration_id}")
            shutil.rmtree(staging, ignore_errors=True)
        return {"ok": True, "shard": shard, "discarded": True,
                "migration_id": migration_id}


def _is_hex64(value: str) -> bool:
    return len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _iso_to_epoch(iso: str) -> float:
    import datetime as _dt
    try:
        return _dt.datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=_dt.timezone.utc).timestamp()
    except Exception:
        return now_ms() / 1000.0
