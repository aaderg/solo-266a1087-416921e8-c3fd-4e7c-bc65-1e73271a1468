"""End-to-end scenario verifier.

Runs inside the ``verifier`` Compose service (or directly on a host with
Python) after the scale-out/drain sequence and after the drained node
container has been stopped.  It independently checks:

1. gateway ring membership/health;
2. gateway reconciliation (ring placement == unique node copies ==
   load-generator observations);
3. the load generator's own self-check (anchor request replay, full blob
   SHA-256 audit, monotonic unique versions, no infra exhaustion);
4. an independent full read of every live package through the gateway
   (bytes + SHA-256 + version headers) and non-empty per-active-node sets.

Exit code 0 means every invariant held.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from typing import Any, Dict, List

from .httputil import TransportError, env, request


class VerifyRunner:
    def __init__(self, gateway_url: str, loadgen_url: str):
        self.gw = gateway_url.rstrip("/")
        self.lg = loadgen_url.rstrip("/")
        self.failures: List[str] = []
        self.passes: List[str] = []

    def ok(self, name: str, detail: str = "") -> None:
        self.passes.append(name)
        print(f"  PASS  {name}" + (f" — {detail}" if detail else ""))

    def fail(self, name: str, detail: str = "") -> None:
        self.failures.append(f"{name}: {detail}")
        print(f"  FAIL  {name} — {detail}")

    def get_json(self, url: str, timeout: float = 30.0) -> Dict[str, Any]:
        resp = request("GET", url, timeout=timeout)
        if resp.status != 200:
            raise RuntimeError(f"GET {url} -> {resp.status}: "
                               f"{resp.body[:300]!r}")
        return resp.json()

    def post_json(self, url: str, timeout: float = 180.0) -> tuple[int, Dict[str, Any]]:
        resp = request("POST", url, body=b"{}",
                       headers={"Content-Type": "application/json"},
                       timeout=timeout)
        try:
            return resp.status, resp.json()
        except Exception:
            return resp.status, {"raw": resp.body.decode("utf-8", "replace")}

    def run(self) -> int:
        print("=" * 72)
        print("EdgeHash end-to-end verification")
        print(f"gateway = {self.gw}")
        print(f"loadgen = {self.lg}")
        print("=" * 72)

        # 1) gateway health + ring ---------------------------------------
        print("\n[1] gateway ring")
        try:
            health = self.get_json(f"{self.gw}/api/health")
            self.ok("gateway_health", f"epoch={health.get('epoch')} "
                                      f"members={health.get('members')}")
        except Exception as exc:
            self.fail("gateway_health", str(exc))
            return self._report()

        try:
            ring = self.get_json(f"{self.gw}/api/ring")
            members = ring.get("members", [])
            for node in ring.get("nodes", []):
                print(f"      node {node['id']:<8} role={node['role']:<8} "
                      f"reachable={node['reachable']} shards={node['owned_shards']:<3} "
                      f"live={node['live_packages']:<4} bytes={node['bytes_live']} "
                      f"rtt_avg={node['rtt_ms_avg']}")
            if len(members) < 2:
                self.fail("ring_members", f"expected >=2 members, got {members}")
            else:
                self.ok("ring_members", ",".join(members))
        except Exception as exc:
            self.fail("ring_fetch", str(exc))
            ring = {}

        # 2) load generator self-check ------------------------------------
        print("\n[2] load generator self-check (anchors, audit, versions)")
        try:
            status, report = self.post_json(f"{self.lg}/verify", timeout=300)
            if status == 200 and report.get("ok"):
                self.ok("loadgen_self_check",
                        f"run={report.get('run_id')} "
                        f"elapsed={report.get('elapsed_seconds')}s")
            else:
                self.fail("loadgen_self_check",
                          json.dumps(report.get("checks", report),
                                     ensure_ascii=False)[:1200])
            for check in report.get("checks", []):
                if check.get("ok"):
                    self.ok("lg/" + check["name"], str(check.get("detail"))[:300])
                else:
                    self.fail("lg/" + check["name"], str(check.get("detail"))[:800])
            anchor = report.get("anchor_report", {})
            failed_anchors = [r for r in anchor.get("results", [])
                               if not r.get("ok")]
            if anchor.get("ok"):
                self.ok("old_request_ids_valid",
                        f"{anchor.get('checked')} anchor requests replay to "
                        f"original receipts")
            else:
                self.fail("old_request_ids_valid",
                          json.dumps(failed_anchors[:5], ensure_ascii=False)[:1000])
        except TransportError as exc:
            self.fail("loadgen_verify", f"loadgen unreachable: {exc}")
        except Exception as exc:
            self.fail("loadgen_verify", repr(exc))

        # 3) gateway reconciliation ---------------------------------------
        print("\n[3] reconciliation (ring vs copies vs loadgen)")
        try:
            recon = self.get_json(f"{self.gw}/api/reconcile", timeout=60)
            summary = recon.get("summary", {})
            print("      summary:", json.dumps(summary, ensure_ascii=False))
            if recon.get("ok"):
                self.ok("reconcile_consistent",
                        f"rows={summary.get('package_rows')} "
                        f"live={summary.get('live_packages')} "
                        f"mismatches={summary.get('mismatch_packages')}")
            else:
                bad_rows = [r for r in recon.get("rows", [])
                            if not r.get("consistent")]
                self.fail("reconcile_consistent",
                          "; ".join(f"{r['package_id']}:{r['issues']}"
                                    for r in bad_rows[:15]))
            if summary.get("each_active_node_nonempty"):
                self.ok("each_active_node_has_live_subset",
                        json.dumps(summary.get("active_node_live_counts")))
            else:
                self.fail("each_active_node_has_live_subset",
                          json.dumps(summary.get("active_node_live_counts")))
        except Exception as exc:
            self.fail("reconcile", repr(exc))

        # 4) independent full blob scan through the gateway ---------------
        print("\n[4] independent read/verify of every live package")
        try:
            listing = self.get_json(f"{self.gw}/api/packages?limit=10000")
            packages = listing.get("packages", [])
            live = [p for p in packages if p.get("status") == "live"]
            deleted = [p for p in packages if p.get("status") == "deleted"]
            per_node: Dict[str, int] = {}
            bad: List[str] = []
            concurrently_deleted = 0
            for rec in live:
                pid = rec["id"]
                resp = request("GET",
                               f"{self.gw}/api/packages/{_enc(pid)}/blob",
                               timeout=60)
                if resp.status == 410 or (resp.status == 404 and
                                          _error_code(resp) in
                                          ("PACKAGE_DELETED",
                                           "PACKAGE_NOT_FOUND")):
                    # The listing was a snapshot; the continuous workload may
                    # have deleted this package in the meantime.  Confirm the
                    # tombstone through metadata (deleted packages must never
                    # serve bytes) and count it as a valid transition.
                    try:
                        meta_resp = request(
                            "GET", f"{self.gw}/api/packages/{_enc(pid)}",
                            timeout=30)
                        meta_rec = meta_resp.json().get("package", {})
                    except Exception:
                        meta_rec = {}
                    if meta_rec.get("status") == "deleted":
                        concurrently_deleted += 1
                        continue
                    bad.append(f"{pid}: blob {resp.status} but meta status="
                               f"{meta_rec.get('status')}")
                    continue
                if resp.status != 200:
                    bad.append(f"{pid}: HTTP {resp.status}")
                    continue
                actual = hashlib.sha256(resp.body).hexdigest()
                header_sha = resp.header("X-Sha256")
                header_ver = int(resp.header("X-Pkg-Version") or 0)
                # The blob response headers are authoritative for the bytes
                # served.  The listing was taken slightly earlier, so under
                # the continuous workload the version may have advanced; that
                # is allowed as long as versions never regress and the
                # served bytes are self-consistent.
                if header_sha != actual:
                    bad.append(f"{pid}: served sha {actual} != header {header_sha}")
                if header_ver < int(rec["version"]):
                    bad.append(f"{pid}: version regressed "
                               f"header={header_ver} listing={rec['version']}")
                if header_ver == int(rec["version"]) and header_sha != rec.get("sha256"):
                    bad.append(f"{pid}: sha differs at same version "
                               f"{header_sha} != {rec.get('sha256')}")
                owner = resp.header("X-Owner-Node") or rec.get("node_id")
                per_node[owner] = per_node.get(owner, 0) + 1
            if not bad:
                self.ok("all_live_bytes_and_versions_readable",
                        f"{len(live)} listed live, {concurrently_deleted} "
                        f"concurrently deleted during scan, "
                        f"read {sum(per_node.values())} current blobs; "
                        f"per-node={per_node}")
            else:
                self.fail("all_live_bytes_and_versions_readable",
                          "; ".join(bad[:20]))
            active = ring_members(self.gw)
            empty = [m for m in active if per_node.get(m, 0) == 0]
            if active and not empty:
                self.ok("read_traffic_covers_each_active_node",
                        json.dumps(per_node))
            else:
                self.fail("read_traffic_covers_each_active_node",
                          f"active={active} per_node={per_node} empty={empty}")
        except Exception as exc:
            self.fail("independent_blob_scan", repr(exc))

        # 5) FDT packages: valid blobs parse, and every live .dtb base that
        #    took part in a build is still a usable base for an overlay.
        self._verify_fdt()

        return self._report()

    def _verify_fdt(self) -> None:
        print("\n[5] device-tree (.dtb/.dtbo) packages")
        try:
            listing = self.get_json(f"{self.gw}/api/fdt/packages")
        except Exception as exc:
            self.fail("fdt_package_list", repr(exc))
            return
        packages = listing.get("packages") or []
        if not packages:
            self.ok("fdt_packages", "no FDT packages present")
            return
        invalid: List[str] = []
        bad_headers: List[str] = []
        live = 0
        for row in packages:
            pid = row["package_id"]
            if row.get("status") != "live":
                continue
            live += 1
            try:
                detail = self.get_json(
                    f"{self.gw}/api/fdt/packages/{_enc(pid)}", timeout=30)
            except Exception as exc:
                invalid.append(f"{pid}: {exc}")
                continue
            if not detail.get("parsed"):
                # Stored-but-invalid quarantine fixtures are expected: the
                # console reports their rejection reason and offset.
                rejection = detail.get("rejection") or {}
                if not rejection.get("code") or rejection.get("offset") is None:
                    invalid.append(f"{pid}: no rejection reason/offset")
                continue
            header = row.get("header") or {}
            if header.get("valid") is not True:
                bad_headers.append(pid)
            summary = detail.get("summary") or {}
            for key in ("node_count", "reserve", "symbols"):
                if key not in summary:
                    invalid.append(f"{pid}: missing {key}")
        if invalid:
            self.fail("fdt_live_packages_well_formed", "; ".join(invalid[:10]))
        else:
            self.ok("fdt_live_packages_well_formed",
                    f"{live} live FDT package(s); invalid ones carry reason+"
                    f"offset")
        if bad_headers:
            self.fail("fdt_headers_valid", ",".join(bad_headers[:10]))
        else:
            self.ok("fdt_headers_valid")

        try:
            records = self.get_json(f"{self.gw}/api/fdt/requests?limit=1000") \
                .get("requests") or []
        except Exception as exc:
            self.fail("fdt_request_log", repr(exc))
            return
        build_ok = [r for r in records
                    if (r.get("params") or {}).get("op") == "fdt-build"
                    and r.get("status") == "ok"]
        rejects = [r for r in records if r.get("status") == "rejected"]
        # A conflicting re-use of an already-recorded request id must 409.
        conflict_ok = False
        if build_ok:
            record = build_ok[0]
            params = record.get("params") or {}
            altered = {
                "request_id": record["request_id"],
                "base_package_id": params.get("base_package_id"),
                "base_version": int(params.get("base_version") or 0) + 1,
                "overlays": params.get("overlays"),
                "output_package_id": params.get("output_package_id"),
            }
            try:
                resp = request("POST", f"{self.gw}/api/fdt/build",
                               body=json.dumps(altered).encode(),
                               headers={"Content-Type": "application/json"},
                               timeout=30)
                conflict_ok = (resp.status == 409 and
                               (_error_code(resp) == "REQUEST_ID_CONFLICT"))
            except Exception as exc:
                self.fail("fdt_request_id_conflict", repr(exc))
        if rejects:
            missing = [r for r in rejects
                       if not (r.get("error") or {}).get("code")]
            if missing:
                self.fail("fdt_rejections_carry_reason",
                          f"{len(missing)} rejected request(s) without code")
            else:
                self.ok("fdt_rejections_carry_reason",
                        f"{len(rejects)} rejected request(s) recorded")
        if build_ok and conflict_ok:
            self.ok("fdt_request_id_conflict",
                    "altered parameters under a used request id -> 409")
        elif build_ok:
            self.fail("fdt_request_id_conflict",
                      "conflicting build request was not rejected")
        if build_ok:
            self.ok("fdt_builds_recorded",
                    f"{len(build_ok)} successful build request(s)")
            replay_fail = []
            for record in build_ok[:5]:
                params = record.get("params") or {}
                try:
                    resp = request(
                        "POST", f"{self.gw}/api/fdt/build",
                        body=json.dumps({
                            "request_id": record["request_id"],
                            "base_package_id": params.get("base_package_id"),
                            "base_version": params.get("base_version"),
                            "overlays": params.get("overlays"),
                            "output_package_id": params.get("output_package_id"),
                            "output_expected_version":
                                params.get("output_expected_version"),
                        }).encode(),
                        headers={"Content-Type": "application/json"},
                        timeout=60)
                except Exception as exc:
                    replay_fail.append(f"{record['request_id']}: {exc}")
                    continue
                try:
                    body_json = resp.json()
                except Exception:
                    body_json = {}
                if resp.status != 200 or not body_json.get(
                        "idempotent_replay"):
                    replay_fail.append(
                        f"{record['request_id']}: {resp.status}")
            if replay_fail:
                self.fail("fdt_build_request_replay",
                          "; ".join(replay_fail[:5]))
            else:
                self.ok("fdt_build_request_replay",
                        "replayed build requests return original receipts")
        else:
            self.ok("fdt_builds_recorded", "no builds recorded")

    def _report(self) -> int:
        print("\n" + "=" * 72)
        print(f"PASSED {len(self.passes)} check(s); FAILED {len(self.failures)}")
        if self.failures:
            print("\nFailure details:")
            for item in self.failures:
                print("  - " + item)
            print("RESULT: FAIL")
            return 1
        print("RESULT: PASS — all invariants hold")
        print("=" * 72)
        return 0


def ring_members(gateway_url: str) -> List[str]:
    try:
        return request("GET", f"{gateway_url}/api/ring", timeout=15).json() \
            .get("members", [])
    except Exception:
        return []


def _enc(pid: str) -> str:
    from urllib.parse import quote
    return quote(pid, safe="")


def _error_code(resp) -> str | None:
    try:
        return (resp.json().get("error") or {}).get("code")
    except Exception:
        return None


def main(argv: List[str] | None = None) -> int:
    gateway_url = env("GATEWAY_URL", "http://127.0.0.1:8080") or \
        "http://127.0.0.1:8080"
    loadgen_url = env("LOADGEN_URL", "http://127.0.0.1:9090") or \
        "http://127.0.0.1:9090"
    if len(sys.argv) > 1:
        gateway_url = sys.argv[1]
    if len(sys.argv) > 2:
        loadgen_url = sys.argv[2]
    runner = VerifyRunner(gateway_url, loadgen_url)
    return runner.run()


if __name__ == "__main__":
    raise SystemExit(main())
