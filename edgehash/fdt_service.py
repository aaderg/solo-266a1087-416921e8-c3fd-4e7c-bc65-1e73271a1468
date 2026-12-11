"""Gateway-side device-tree services.

* quarantine-write of ``.dtb`` / ``.dtbo`` payloads (validate, then apply the
  ordinary conditional write path);
* overlay builds: pick a live base (in this or any other shard/package) at a
  pinned version, stack one or more live ``.dtbo`` packages, merge, and
  either create a new package or bump the ordinary version of an existing
  one;
* a durable request log so identical build requests replay their original
  receipt and conflicting re-use of a request id is rejected with 409;
* validation reporting with reason codes and byte offsets (tree, reserved
  memory and symbols are exposed to the console).

Rejected requests never touch package state; the request record is persisted
so it survives a gateway restart.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import threading
from typing import Any, Dict, List, Optional, Tuple

from .fdt import model, samples
from .fdt.errors import FdtError
from .fdt.overlay import MergeReport, apply_overlay
from .fdt.model import (FDT_MAGIC, HEADER_SIZE, MAX_FDT_BYTES, DeviceTree,
                        kind_of, parse)

REQUEST_LOG_LIMIT = 10000


class FdtRequestError(Exception):
    def __init__(self, status: int, code: str, message: str,
                 extra: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.extra = extra or {}

    def payload(self) -> Dict[str, Any]:
        out = {"ok": False,
               "error": {"code": self.code, "message": self.message}}
        out["error"].update(self.extra)
        return out


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _fingerprint(params: Dict[str, Any]) -> str:
    material = json.dumps(params, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def probe_blob(blob: bytes) -> Dict[str, Any]:
    """Cheap header probe; full parsing is done on demand."""
    info: Dict[str, Any] = {"size": len(blob), "valid": False}
    if len(blob) < HEADER_SIZE:
        info.update({"code": "TRUNCATED", "offset": len(blob),
                     "message": f"needs {HEADER_SIZE} header bytes"})
        return info
    magic, total, off_struct, off_str, off_rsv, version = struct.unpack_from(
        ">6I", blob, 0)
    info.update({"magic": magic, "declared_total": total,
                 "off_struct": off_struct, "off_strings": off_str,
                 "off_rsv": off_rsv, "version": version})
    if magic != FDT_MAGIC:
        info.update({"code": "BAD_MAGIC", "offset": 0,
                     "message": "bad FDT magic"})
        return info
    if total > len(blob):
        info.update({"code": "TRUNCATED", "offset": len(blob),
                     "message": f"declared total {total} > actual {len(blob)}"})
        return info
    info["valid"] = True
    return info


class FdtService:
    def __init__(self, app: Any):
        self.app = app
        self.lock = threading.RLock()
        self.state_dir = getattr(app, "state_dir", "/state")
        self.path = os.path.join(self.state_dir, "fdt-requests.json")
        self.requests: Dict[str, Dict[str, Any]] = {}
        self._load()

    # ------------------------------------------------------------- storage
    def _load(self) -> None:
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
            if isinstance(data, dict):
                self.requests = data.get("requests", {}) or {}
        except FileNotFoundError:
            self.requests = {}
        except (OSError, json.JSONDecodeError) as exc:
            self.app.log_event("fdt_request_log_reset",
                               f"cannot read {self.path}: {exc}",
                               error=str(exc))
            self.requests = {}

    def _save(self) -> None:
        if len(self.requests) > REQUEST_LOG_LIMIT:
            ordered = sorted(self.requests.items(),
                             key=lambda kv: kv[1].get("seq", 0))
            self.requests = dict(ordered[-REQUEST_LOG_LIMIT:])
        tmp = self.path + ".tmp"
        os.makedirs(self.state_dir, exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump({"requests": self.requests}, handle, indent=1,
                      sort_keys=True)
        os.replace(tmp, self.path)

    def request_records(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self.lock:
            rows = sorted(self.requests.values(),
                          key=lambda r: r.get("seq", 0), reverse=True)
        return rows[:limit]

    # ---------------------------------------------------------- package IO
    def _meta(self, package_id: str) -> Dict[str, Any]:
        try:
            data, shard, owner = self.app.forward_read_meta(package_id)
        except Exception as exc:  # GatewayError or transport
            status = getattr(exc, "status", 502)
            code = getattr(exc, "code", "UPSTREAM_UNREACHABLE")
            raise FdtRequestError(
                status if status >= 400 else 502, code,
                f"cannot read metadata for {package_id}: {exc}") from exc
        record = dict(data.get("package") or {})
        record["_shard"] = shard
        record["_owner"] = owner
        return record

    def _blob(self, package_id: str) -> bytes:
        try:
            result = self.app.forward_read_blob(package_id)
        except Exception as exc:  # noqa: BLE001
            status = getattr(exc, "status", 502)
            code = getattr(exc, "code", "UPSTREAM_UNREACHABLE")
            raise FdtRequestError(
                status if status >= 400 else 502, code,
                f"cannot read {package_id}: {exc}") from exc
        if result.status != 200:
            try:
                code = (json.loads(result.body or b"{}")
                        .get("error") or {}).get("code", "PACKAGE_READ_FAILED")
            except (json.JSONDecodeError, AttributeError):
                code = "PACKAGE_READ_FAILED"
            raise FdtRequestError(
                result.status if result.status >= 400 else 502, code,
                f"cannot read {package_id}: HTTP {result.status}",
                {"package_id": package_id})
        return result.body

    def require_package(self, package_id: str, *, kind: str,
                        version: Optional[int], role: str) -> Tuple[Dict, bytes]:
        record = self._meta(package_id)
        if record.get("status") != "live":
            raise FdtRequestError(
                409, "BASE_DELETED" if role == "base" else "OVERLAY_DELETED",
                f"{role} {package_id!r} is deleted (tombstone retained); a "
                f"live package is required",
                {"role": role, "package_id": package_id,
                 "current_status": record.get("status"),
                 "current_version": record.get("version")})
        actual_kind = kind_of(package_id)
        if actual_kind != kind:
            raise FdtRequestError(
                409, "BASE_NOT_DTB" if role == "base" else "OVERLAY_NOT_DTBO",
                f"{role} {package_id!r} is not a .{kind} package"
                + (f" (got .{actual_kind})" if actual_kind else ""),
                {"role": role, "package_id": package_id,
                 "kind": actual_kind or "unknown"})
        if version is not None and int(record.get("version", -1)) != int(version):
            raise FdtRequestError(
                409, "VERSION_MISMATCH",
                f"{role} {package_id!r} is at version "
                f"{record.get('version')}, request pinned version {version}",
                {"role": role, "package_id": package_id,
                 "expected_version": version,
                 "current_version": record.get("version"),
                 "current_status": record.get("status")})
        blob = self._blob(package_id)
        if len(blob) > MAX_FDT_BYTES:
            raise FdtRequestError(
                422, "FDT_TOO_LARGE",
                f"{role} {package_id!r} is {len(blob)} bytes; limit is "
                f"{MAX_FDT_BYTES}", {"package_id": package_id,
                                     "size": len(blob), "offset": 0})
        return record, blob

    # ------------------------------------------------------------ validate
    def validate_package(self, package_id: str,
                         version: Optional[int] = None) -> Dict[str, Any]:
        kind = kind_of(package_id)
        if kind is None:
            raise FdtRequestError(
                409, "NOT_FDT",
                f"package {package_id!r} does not end in .dtb or .dtbo",
                {"package_id": package_id})
        role = "base" if kind == "dtb" else "overlay"
        record, blob = self.require_package(package_id, kind=kind,
                                            version=version, role=role)
        try:
            tree = parse(blob)
        except FdtError as exc:
            return {"ok": True, "valid": False, "package_id": package_id,
                    "kind": kind, "version": record.get("version"),
                    "sha256": record.get("sha256"), "size": len(blob),
                    "rejection": exc.to_dict()}
        summary = model.summary(tree)
        return {"ok": True, "valid": True, "package_id": package_id,
                "kind": kind, "version": record.get("version"),
                "sha256": record.get("sha256"), "size": len(blob),
                "summary": summary}

    def detail(self, package_id: str) -> Dict[str, Any]:
        kind = kind_of(package_id)
        record = self._meta(package_id)
        blob = self._blob(package_id)
        out: Dict[str, Any] = {
            "package_id": package_id,
            "kind": kind or "other",
            "status": record.get("status"),
            "version": record.get("version"),
            "sha256": record.get("sha256"),
            "size": len(blob),
            "shard": record.get("_shard"),
            "owner_node": record.get("_owner"),
            "header": probe_blob(blob),
        }
        if kind is None:
            out.update({"ok": True, "parsed": False,
                        "reason": "not a .dtb/.dtbo package"})
            return out
        try:
            tree = parse(blob)
        except FdtError as exc:
            out.update({"ok": True, "parsed": False,
                        "rejection": exc.to_dict()})
            return out
        out.update({"ok": True, "parsed": True,
                    "summary": model.summary(tree),
                    "view": model.tree_view(tree)})
        return out

    def list_fdt_packages(self) -> List[Dict[str, Any]]:
        rows: List[Dict[str, Any]] = []
        for record in self.app.list_packages():
            pid = record.get("id", "")
            kind = kind_of(pid)
            if kind is None:
                continue
            row = {
                "package_id": pid,
                "kind": kind,
                "status": record.get("status"),
                "version": record.get("version"),
                "size": record.get("size"),
                "sha256": record.get("sha256"),
                "node_id": record.get("node_id"),
                "shard": record.get("shard"),
            }
            if record.get("status") == "live":
                try:
                    blob = self._blob(pid)
                    row["header"] = probe_blob(blob)
                except FdtRequestError as exc:
                    row["header"] = {"valid": False, "code": exc.code,
                                     "message": exc.message}
            rows.append(row)
        rows.sort(key=lambda r: r["package_id"])
        return rows

    # ------------------------------------------------------------- requests
    def _begin_request(self, request_id: str, params: Dict[str, Any]
                       ) -> Tuple[Optional[Dict[str, Any]], str]:
        fp = _fingerprint(params)
        with self.lock:
            existing = self.requests.get(request_id)
            if existing is not None:
                if existing.get("fingerprint") != fp:
                    raise FdtRequestError(
                        409, "REQUEST_ID_CONFLICT",
                        f"request id {request_id} was already used with "
                        f"different parameters",
                        {"request_id": request_id,
                         "original_fingerprint": existing.get("fingerprint")})
                if existing.get("status") == "rejected":
                    error = existing.get("error") or {}
                    raise FdtRequestError(
                        int(error.get("status", 422)),
                        str(error.get("code", "FDT_INVALID")),
                        "identical previously-rejected request replayed; "
                        "the original rejection is preserved",
                        {k: v for k, v in error.items()
                         if k not in ("code", "message", "status")}
                        | {"request_id": request_id})
                receipt = dict(existing.get("receipt") or {})
                receipt["idempotent_replay"] = True
                return receipt, fp
        return None, fp

    def _finish_request(self, request_id: str, fp: str,
                        params: Dict[str, Any], status: str,
                        receipt: Optional[Dict[str, Any]],
                        error: Optional[Dict[str, Any]] = None) -> None:
        if error is not None:
            error = dict(error)
            error.setdefault("status", 422)
        with self.lock:
            seq = max((r.get("seq", 0) for r in self.requests.values()),
                      default=0) + 1
            self.requests[request_id] = {
                "request_id": request_id,
                "fingerprint": fp,
                "params": params,
                "status": status,
                "receipt": receipt,
                "error": error,
                "seq": seq,
                "at": self.app.now_iso(),
            }
            self._save()

    # -------------------------------------------------------- quarantine PUT
    def quarantine_write(self, package_id: str, blob: bytes,
                         request_id: str, expected_version: int,
                         claimed_sha: Optional[str]) -> Dict[str, Any]:
        kind = kind_of(package_id)
        if kind is None:
            raise FdtRequestError(
                409, "NOT_FDT",
                f"package {package_id!r} does not end in .dtb or .dtbo",
                {"package_id": package_id})
        if not request_id:
            raise FdtRequestError(400, "MISSING_REQUEST_ID",
                                  "X-Request-Id header is required")
        if expected_version is None or expected_version < 0:
            raise FdtRequestError(400, "INVALID_EXPECTED_VERSION",
                                  "X-Expected-Version must be a non-negative "
                                  "integer")
        if len(blob) > MAX_FDT_BYTES:
            raise FdtRequestError(
                422, "FDT_TOO_LARGE",
                f"device tree is {len(blob)} bytes; limit is "
                f"{MAX_FDT_BYTES}", {"size": len(blob), "offset": 0})
        params = {"op": "quarantine-write", "package_id": package_id,
                  "kind": kind, "expected_version": expected_version,
                  "sha256": _sha256(blob), "size": len(blob)}
        receipt, fp = self._begin_request(request_id, params)
        if receipt is not None:
            return receipt
        try:
            tree = parse(blob)  # full quarantine validation
        except FdtError as exc:
            self._finish_request(request_id, fp, params, "rejected", None,
                                 exc.to_dict())
            raise FdtRequestError(422, "FDT_INVALID",
                                  f"quarantined write rejected: {exc.message}",
                                  {"reason": exc.code, "offset": exc.offset,
                                   "package_id": package_id,
                                   **{k: v for k, v in exc.context.items()}})
        headers = {"X-Request-Id": f"fdt-{request_id}",
                   "X-Expected-Version": str(expected_version),
                   "X-Sha256": _sha256(blob),
                   "Content-Type": "application/octet-stream"}
        result = self.app.forward_write("PUT", package_id, blob, headers)
        try:
            body = json.loads(result.body or b"{}")
        except json.JSONDecodeError:
            body = {"raw": result.body[:200].decode("utf-8", "replace")}
        if result.status >= 400:
            self._finish_request(request_id, fp, params, "rejected", None,
                                 body.get("error") or body)
            raise FdtRequestError(
                result.status,
                (body.get("error") or {}).get("code", "WRITE_REJECTED"),
                (body.get("error") or {}).get("message",
                                              f"write rejected ({result.status})"),
                {k: v for k, v in (body.get("error") or {}).items()
                 if k not in ("code", "message")})
        receipt = dict(body)
        receipt.update({"fdt": {"kind": kind,
                                "summary": model.summary(tree)}})
        self._finish_request(request_id, fp, params, "ok", receipt)
        return receipt

    # ---------------------------------------------------------------- build
    def build(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        request_id = str(payload.get("request_id") or "").strip()
        if not request_id:
            raise FdtRequestError(400, "MISSING_REQUEST_ID",
                                  "request_id is required")
        base_id = str(payload.get("base_package_id") or "").strip()
        if not base_id:
            raise FdtRequestError(400, "MISSING_BASE",
                                  "base_package_id is required")
        base_version = payload.get("base_version")
        if base_version is None:
            raise FdtRequestError(400, "MISSING_BASE_VERSION",
                                  "base_version is required (pinned live "
                                  "version of the base package)")
        try:
            base_version = int(base_version)
        except (TypeError, ValueError):
            raise FdtRequestError(400, "INVALID_BASE_VERSION",
                                  "base_version must be an integer")
        raw_overlays = payload.get("overlays") or []
        if not isinstance(raw_overlays, list) or not raw_overlays:
            raise FdtRequestError(400, "MISSING_OVERLAYS",
                                  "overlays must be a non-empty list")
        overlays: List[Dict[str, Any]] = []
        for item in raw_overlays:
            if isinstance(item, str):
                overlays.append({"package_id": item, "version": None})
            elif isinstance(item, dict) and item.get("package_id"):
                version = item.get("version")
                overlays.append({
                    "package_id": str(item["package_id"]),
                    "version": int(version) if version is not None else None})
            else:
                raise FdtRequestError(400, "BAD_OVERLAY",
                                      "each overlay must be a package id or "
                                      "an object with package_id/version")
        out_id = str(payload.get("output_package_id") or base_id).strip()
        if kind_of(out_id) != "dtb":
            raise FdtRequestError(
                409, "OUTPUT_NOT_DTB",
                f"output package {out_id!r} must end in .dtb",
                {"output_package_id": out_id})
        raw_out_expected = payload.get("output_expected_version")
        if raw_out_expected is None:
            out_expected = base_version if out_id == base_id else 0
        else:
            try:
                out_expected = int(raw_out_expected)
            except (TypeError, ValueError):
                raise FdtRequestError(400, "INVALID_EXPECTED_VERSION",
                                      "output_expected_version must be an "
                                      "integer")
        if out_id == base_id and out_expected != base_version:
            raise FdtRequestError(
                409, "VERSION_MISMATCH",
                f"in-place build must advance the base from its pinned "
                f"version {base_version}, got output expected "
                f"{out_expected}",
                {"expected_version": out_expected,
                 "current_version": base_version})

        params = {
            "op": "fdt-build",
            "base_package_id": base_id,
            "base_version": base_version,
            "overlays": overlays,
            "output_package_id": out_id,
            "output_expected_version": out_expected,
        }
        replay, fp = self._begin_request(request_id, params)
        if replay is not None:
            return replay

        try:
            merged = self._merge_packages(base_id, base_version, overlays)
        except FdtRequestError as exc:
            self._finish_request(request_id, fp, params, "rejected", None,
                                 exc.payload()["error"])
            raise
        except FdtError as exc:  # pragma: no cover - wrapped below
            self._finish_request(request_id, fp, params, "rejected", None,
                                 exc.to_dict())
            raise FdtRequestError(422, "FDT_INVALID", exc.message,
                                  {"reason": exc.code, "offset": exc.offset,
                                   **exc.context})

        tree, report, blob = merged
        headers = {"X-Request-Id": f"fdt-{request_id}",
                   "X-Expected-Version": str(out_expected),
                   "X-Sha256": _sha256(blob),
                   "Content-Type": "application/octet-stream"}
        result = self.app.forward_write("PUT", out_id, blob, headers)
        try:
            body = json.loads(result.body or b"{}")
        except json.JSONDecodeError:
            body = {"raw": result.body[:200].decode("utf-8", "replace")}
        if result.status >= 400:
            self._finish_request(request_id, fp, params, "rejected", None,
                                 body.get("error") or body)
            err = body.get("error") or {}
            raise FdtRequestError(
                result.status, err.get("code", "WRITE_REJECTED"),
                err.get("message", f"output write rejected "
                                   f"({result.status})"),
                {k: v for k, v in err.items() if k not in ("code", "message")})

        receipt = dict(body)
        receipt.update({
            "fdt": {
                "request_id": request_id,
                "base_package_id": base_id,
                "base_version": base_version,
                "overlays": overlays,
                "output_package_id": out_id,
                "output_version": body.get("version"),
                "sha256": body.get("sha256") or _sha256(blob),
                "size": len(blob),
                "merge": report.to_dict(),
                "summary": model.summary(tree),
            },
            "idempotent_replay": False,
        })
        self._finish_request(request_id, fp, params, "ok", receipt)
        self.app.log_event(
            "fdt_build_ok",
            f"merged {base_id}@v{base_version} + "
            f"{len(overlays)} overlay(s) -> {out_id} v{body.get('version')}",
            base=base_id, output=out_id, overlays=[o["package_id"]
                                                   for o in overlays])
        return receipt

    def _merge_packages(self, base_id: str, base_version: int,
                        overlays: List[Dict[str, Any]]
                        ) -> Tuple[DeviceTree, MergeReport, bytes]:
        _base_record, base_blob = self.require_package(
            base_id, kind="dtb", version=base_version, role="base")
        try:
            base_tree = parse(base_blob)
        except FdtError as exc:
            raise FdtRequestError(
                422, "FDT_INVALID",
                f"base {base_id!r} is not a valid device tree: "
                f"{exc.message}",
                {"stage": "parse-base", "package_id": base_id,
                 "reason": exc.code, "offset": exc.offset,
                 **exc.context})
        result = base_tree
        combined = MergeReport()
        for index, overlay in enumerate(overlays):
            oid = overlay["package_id"]
            _record, overlay_blob = self.require_package(
                oid, kind="dtbo", version=overlay.get("version"),
                role="overlay")
            try:
                overlay_tree = parse(overlay_blob)
            except FdtError as exc:
                raise FdtRequestError(
                    422, "FDT_INVALID",
                    f"overlay {oid!r} is not a valid device tree: "
                    f"{exc.message}",
                    {"stage": f"parse-overlay:{oid}", "package_id": oid,
                     "reason": exc.code, "offset": exc.offset,
                     **exc.context})
            try:
                result, one = apply_overlay(result, overlay_tree)
            except FdtError as exc:
                raise FdtRequestError(
                    422, "FDT_INVALID",
                    f"overlay {oid!r} cannot be applied: {exc.message}",
                    {"stage": f"merge-overlay:{oid}", "package_id": oid,
                     "reason": exc.code, "offset": exc.offset,
                     "overlay_index": index, **exc.context})
            combined = _accumulate(combined, one)
        try:
            blob = model.build(result,
                               preferred_strings=result.string_table)
        except FdtError as exc:
            raise FdtRequestError(
                422, "FDT_INVALID",
                f"merged device tree cannot be serialized: {exc.message}",
                {"stage": "serialize", "reason": exc.code,
                 "offset": exc.offset, **exc.context})
        if len(blob) > MAX_FDT_BYTES:
            raise FdtRequestError(
                422, "FDT_TOO_LARGE",
                f"merged device tree is {len(blob)} bytes; limit is "
                f"{MAX_FDT_BYTES}", {"size": len(blob), "offset": 0})
        result.raw = blob
        return result, combined, blob

    # ---------------------------------------------------------------- seed
    def seed_samples(self, request_prefix: str = "seed") -> Dict[str, Any]:
        installed: List[Dict[str, Any]] = []
        failures: List[Dict[str, Any]] = []
        for name in samples.SAMPLES:
            try:
                blob = samples.build_sample(name)
            except Exception as exc:  # noqa: BLE001
                failures.append({"sample": name, "error": str(exc)})
                continue
            package_id = _sample_package_id(name)
            sha = _sha256(blob)
            if name == "base.dtb":
                expected = 0
            else:
                expected = 0
            headers = {"X-Request-Id": f"{request_prefix}-{name}-{sha[:12]}",
                       "X-Expected-Version": str(expected),
                       "X-Sha256": sha,
                       "Content-Type": "application/octet-stream"}
            result = self.app.forward_write("PUT", package_id, blob, headers)
            try:
                body = json.loads(result.body or b"{}")
            except json.JSONDecodeError:
                body = {}
            if result.status == 200:
                installed.append({"sample": name, "package_id": package_id,
                                  "kind": kind_of(package_id),
                                  "version": body.get("version"),
                                  "valid": samples.is_valid_sample(name)})
            else:
                # Already present with the same bytes replays above; a
                # differing copy is reported without disturbing state.
                failures.append({
                    "sample": name, "package_id": package_id,
                    "status": result.status,
                    "error": (body.get("error") or {}).get("message")})
        return {"ok": not failures, "installed": installed,
                "failures": failures}


def _sample_package_id(name: str) -> str:
    stem = name.rsplit(".", 1)[0].replace("_", "-")
    kind = "dtb" if name.endswith(".dtb") else "dtbo"
    return f"fdt-sample-{stem}.{kind}"


def _accumulate(total: MergeReport, one: MergeReport) -> MergeReport:
    total.fragments_applied += one.fragments_applied
    total.nodes_created += one.nodes_created
    total.nodes_updated += one.nodes_updated
    total.properties_set += one.properties_set
    total.properties_overwritten += one.properties_overwritten
    total.phandle_shift = max(total.phandle_shift, one.phandle_shift)
    total.local_fixups_applied += one.local_fixups_applied
    total.external_fixups_applied += one.external_fixups_applied
    total.reserve_added += one.reserve_added
    total.symbols_added += one.symbols_added
    total.metadata_stripped += one.metadata_stripped
    total.details.extend(one.details)
    return total
