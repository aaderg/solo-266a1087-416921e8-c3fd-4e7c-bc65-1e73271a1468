#!/usr/bin/env python3
"""Native (no-Docker) end-to-end scenario driver for EdgeHash.

Spawns the same Python entrypoints used inside the containers as independent
processes with independent volume directories, then drives the exact scenario
from the task:

  start node-1 + node-2 + gateway (+ load generator)
  -> HTTP semantic smoke (req id / expected version / SHA / race)
  -> scale-out node-3 while it is down  => TARGET_UNREACHABLE + unchanged ring
  -> start node-3, scale out (only changed shards move)
  -> concurrent load keeps running throughout
  -> drain node-1 (all its shards move, source copies purged)
  -> SIGTERM/SIGKILL node-1 (analog of `docker compose stop node1`)
  -> run `python -m edgehash.verify` (anchors/old request ids, audit,
     reconcile, independent blob scan)
  -> check the web console assets are served

Usage: python3 tools/local_e2e.py
Env knobs: E2E_PORT_GW / E2E_PORT_N1 / E2E_PORT_N2 / E2E_PORT_N3 /
           E2E_PORT_LG / E2E_SETTLE_SCALE / E2E_SETTLE_DRAIN / E2E_WORKERS
"""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUNTIME = ROOT / ".runtime" / f"e2e-{time.strftime('%Y%m%d-%H%M%S')}"
LOGS = RUNTIME / "logs"

GW_PORT = int(os.environ.get("E2E_PORT_GW", "18080"))
N1_PORT = int(os.environ.get("E2E_PORT_N1", "18101"))
N2_PORT = int(os.environ.get("E2E_PORT_N2", "18102"))
N3_PORT = int(os.environ.get("E2E_PORT_N3", "18103"))
LG_PORT = int(os.environ.get("E2E_PORT_LG", "19091"))
SETTLE_SCALE = float(os.environ.get("E2E_SETTLE_SCALE", "12"))
SETTLE_DRAIN = float(os.environ.get("E2E_SETTLE_DRAIN", "15"))
WORKERS = os.environ.get("E2E_WORKERS", "16")

GW_URL = f"http://127.0.0.1:{GW_PORT}"
LG_URL = f"http://127.0.0.1:{LG_PORT}"

failures: list[str] = []
passes = 0


def check(name: str, condition: bool, detail: str = "") -> None:
    global passes
    if condition:
        passes += 1
        print(f"  PASS  {name} {detail}", flush=True)
    else:
        failures.append(f"{name}: {detail}")
        print(f"  FAIL  {name} {detail}", flush=True)


def section(title: str) -> None:
    print("\n" + "=" * 78 + f"\n{title}\n" + "=" * 78, flush=True)


def http(method: str, url: str, payload=None, headers=None, timeout=30):
    data = None
    hdrs = dict(headers or {})
    if payload is not None:
        data = json.dumps(payload).encode()
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            try:
                return resp.status, json.loads(raw.decode())
            except Exception:
                return resp.status, raw
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            return exc.code, json.loads(raw.decode())
        except Exception:
            return exc.code, raw


def wait_health(url: str, timeout: float = 60, path: str = "/health") -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url + path, timeout=3) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(0.5)
    return False


def port_free(port: int) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.3)
    try:
        s.connect(("127.0.0.1", port))
        return False
    except OSError:
        return True
    finally:
        s.close()


class Proc:
    def __init__(self, name: str, args: list[str], env: dict[str, str],
                 log_name: str):
        self.name = name
        log_path = LOGS / log_name
        self.log_fh = open(log_path, "wb")
        self.proc = subprocess.Popen(
            args, cwd=str(ROOT), env=env,
            stdout=self.log_fh, stderr=subprocess.STDOUT,
            start_new_session=True)
        self.log_path = log_path

    def alive(self) -> bool:
        return self.proc.poll() is None

    def stop(self, grace: float = 8.0) -> None:
        if not self.alive():
            self.log_fh.close()
            return
        try:
            os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            self.proc.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
            self.proc.wait(timeout=5)
        self.log_fh.close()

    def tail(self, n: int = 25) -> str:
        try:
            lines = self.log_path.read_text(errors="replace").splitlines()
            return "\n".join(lines[-n:])
        except Exception:
            return "<no log>"


def base_env(**overrides) -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    env["PYTHONUNBUFFERED"] = "1"
    env.update(overrides)
    return env


def main() -> int:
    LOGS.mkdir(parents=True, exist_ok=True)
    (RUNTIME / "n1").mkdir(parents=True, exist_ok=True)
    (RUNTIME / "n2").mkdir(parents=True, exist_ok=True)
    (RUNTIME / "n3").mkdir(parents=True, exist_ok=True)
    (RUNTIME / "gw").mkdir(parents=True, exist_ok=True)
    (RUNTIME / "load").mkdir(parents=True, exist_ok=True)

    for port, label in [(GW_PORT, "gateway"), (N1_PORT, "node1"),
                        (N2_PORT, "node2"), (N3_PORT, "node3"),
                        (LG_PORT, "loadgen")]:
        if not port_free(port):
            print(f"port {port} ({label}) already in use; set E2E_PORT_* or "
                  f"stop the conflicting process", file=sys.stderr)
            return 2

    procs: list[Proc] = []
    node1: Proc | None = None
    try:
        section("PHASE 0 — start initial topology (gateway + node-1 + node-2)")
        n1 = Proc("node1", [sys.executable, "-m", "edgehash.node_server"],
                  base_env(NODE_ID="node-1", NODE_PORT=str(N1_PORT),
                           NODE_HOST="127.0.0.1", DATA_DIR=str(RUNTIME / "n1"),
                           LOG_HTTP="1"), "node1.log")
        n2 = Proc("node2", [sys.executable, "-m", "edgehash.node_server"],
                  base_env(NODE_ID="node-2", NODE_PORT=str(N2_PORT),
                           NODE_HOST="127.0.0.1", DATA_DIR=str(RUNTIME / "n2"),
                           LOG_HTTP="1"), "node2.log")
        gw = Proc("gateway", [sys.executable, "-m", "edgehash.gateway"],
                  base_env(HTTP_HOST="127.0.0.1", HTTP_PORT=str(GW_PORT),
                           STATE_DIR=str(RUNTIME / "gw"),
                           NODE_URLS=f"node-1=http://127.0.0.1:{N1_PORT},"
                                     f"node-2=http://127.0.0.1:{N2_PORT},"
                                     f"node-3=http://127.0.0.1:{N3_PORT}",
                           INITIAL_MEMBERS="node-1,node-2",
                           LOADGEN_URL=LG_URL,
                           DOCKER_SOCK=str(RUNTIME / "nonexistent-docker.sock"),
                           AUTO_START_CONTAINERS="0",
                           PROBE_INTERVAL_SECONDS="2", LOG_HTTP="1"),
                  "gateway.log")
        procs.extend([n1, n2, gw])
        node1 = n1

        check("node1 healthy", wait_health(f"http://127.0.0.1:{N1_PORT}"),
              f"log: {n1.log_path}")
        check("node2 healthy", wait_health(f"http://127.0.0.1:{N2_PORT}"),
              f"log: {n2.log_path}")
        check("gateway healthy", wait_health(GW_URL, path="/api/health"),
              f"log: {gw.log_path}")
        if failures:
            print(n1.tail()); print(n2.tail()); print(gw.tail())
            return finish()

        st, ring0 = http("GET", f"{GW_URL}/api/ring")
        members0 = ring0.get("members")
        placement0 = ring0.get("placement")
        check("initial ring has exactly node-1,node-2",
              st == 200 and members0 == ["node-1", "node-2"], str(members0))

        section("PHASE 1 — public API semantic smoke (req id / version / SHA / race)")
        smoke = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "api_smoke.py"), GW_URL],
            cwd=str(ROOT), env=base_env(), capture_output=True, text=True,
            timeout=240)
        print(smoke.stdout[-6000:], flush=True)
        if smoke.returncode != 0:
            print(smoke.stderr[-2000:])
        check("api_smoke suite passes", smoke.returncode == 0,
              f"rc={smoke.returncode}")

        section("PHASE 2 — start concurrent load generator and wait warmup")
        lg = Proc("loadgen", [sys.executable, "-m", "edgehash.loadgen"],
                  base_env(GATEWAY_URL=GW_URL, STATUS_PORT=str(LG_PORT),
                           DATA_DIR=str(RUNTIME / "load"),
                           WORKERS=WORKERS, POOL_SIZE="120",
                           LOAD_DURATION_SECONDS="0",
                           INITIAL_MEMBERS="node-1,node-2",
                           LOG_HTTP="0"), "loadgen.log")
        procs.append(lg)
        check("loadgen status up", wait_health(LG_URL, path="/healthz"))
        warm = False
        for _ in range(120):
            st, status = http("GET", f"{LG_URL}/status")
            if st == 200 and status.get("warmup_done"):
                warm = True
                break
            if not lg.alive():
                print(lg.tail())
                break
            time.sleep(1)
        check("loadgen warmup complete (pool + anchors)", warm,
              f"log tail:\n{lg.tail(15)}")

        section("PHASE 3 — scale-out with node-3 DOWN must roll back losslessly")
        st, rb = http("POST", f"{GW_URL}/api/cluster/scale-out",
                      {"node_id": "node-3"}, timeout=60)
        code = (rb.get("error") or {}).get("code") if isinstance(rb, dict) else None
        check("scale-out unreachable -> 503 TARGET_UNREACHABLE",
              st == 503 and code == "TARGET_UNREACHABLE", f"status={st} code={code}")
        st, ring_after_rb = http("GET", f"{GW_URL}/api/ring")
        check("ring membership unchanged after rollback",
              ring_after_rb.get("members") == ["node-1", "node-2"],
              str(ring_after_rb.get("members")))
        check("placement unchanged after rollback",
              ring_after_rb.get("placement") == placement0)
        st, recon_rb = http("GET", f"{GW_URL}/api/reconcile", timeout=60)
        check("cluster still reconciles after aborted scale",
              st == 200 and recon_rb.get("ok") is True,
              json.dumps(recon_rb.get("summary", {}), ensure_ascii=False)[:400])

        section("PHASE 3.5 — FDT quarantine + cross-shard overlay build under load")
        fdt = run_fdt_scenario(GW_URL)
        check("FDT quarantine/build scenario passes", fdt["ok"],
              fdt.get("detail", ""))

        section("PHASE 4 — start node-3 and scale the ring in")
        n3 = Proc("node3", [sys.executable, "-m", "edgehash.node_server"],
                  base_env(NODE_ID="node-3", NODE_PORT=str(N3_PORT),
                           NODE_HOST="127.0.0.1", DATA_DIR=str(RUNTIME / "n3"),
                           LOG_HTTP="1"), "node3.log")
        procs.append(n3)
        check("node3 healthy", wait_health(f"http://127.0.0.1:{N3_PORT}"),
              f"log: {n3.log_path}")
        time.sleep(1)
        t0 = time.time()
        st, scale = http("POST", f"{GW_URL}/api/cluster/scale-out",
                         {"node_id": "node-3"}, timeout=300)
        dt_scale = time.time() - t0
        rb_report = scale.get("rebalance", {}) if isinstance(scale, dict) else {}
        check("scale-out HTTP 200", st == 200, f"status={st} {str(scale)[:300]}")
        check("scale-out report ok", rb_report.get("ok") is True,
              f"changed={rb_report.get('changed_shards')} "
              f"results={len(rb_report.get('results', []))}")
        check("scale-out moved only the delta shards",
              rb_report.get("changed_shards") == 49,
              f"changed={rb_report.get('changed_shards')} (expected 49)")
        failed_moves = [r for r in rb_report.get("results", [])
                        if r.get("status") != "migrated"]
        check("every delta shard migrated", not failed_moves,
              f"failed={failed_moves[:3]}  elapsed={dt_scale:.1f}s")
        st, ring3 = http("GET", f"{GW_URL}/api/ring")
        check("members now node-1,node-2,node-3",
              ring3.get("members") == ["node-1", "node-2", "node-3"],
              str(ring3.get("members")))
        st, recon3 = http("GET", f"{GW_URL}/api/reconcile", timeout=120)
        s3 = recon3.get("summary", {})
        check("reconcile after scale: no mismatches",
              recon3.get("ok") is True and s3.get("mismatch_packages") == 0,
              json.dumps(s3, ensure_ascii=False)[:600])
        counts3 = s3.get("active_node_live_counts", {})
        check("each active node holds a non-empty live subset after scale",
              all(counts3.get(n, 0) > 0 for n in ("node-1", "node-2", "node-3")),
              str(counts3))
        st, n3stats = http("GET", f"http://127.0.0.1:{N3_PORT}/health")
        check("node3 actually stores migrated packages",
              n3stats.get("live_packages", 0) > 0,
              f"live={n3stats.get('live_packages')}")

        print(f"\n  ... letting concurrent load run {SETTLE_SCALE}s on 3 nodes ...",
              flush=True)
        time.sleep(SETTLE_SCALE)
        st, lgstat = http("GET", f"{LG_URL}/status")
        print(f"  loadgen during scale settle: {lgstat.get('counters', {})}",
              flush=True)

        section("PHASE 5 — drain / remove node-1")
        t0 = time.time()
        st, drain = http("POST", f"{GW_URL}/api/cluster/drain",
                         {"node_id": "node-1"}, timeout=300)
        dt_drain = time.time() - t0
        dr = drain.get("rebalance", {}) if isinstance(drain, dict) else {}
        check("drain HTTP 200", st == 200, f"status={st} {str(drain)[:300]}")
        check("drain report ok", dr.get("ok") is True,
              f"changed={dr.get('changed_shards')}")
        check("drain moved all 41 node-1 shards",
              dr.get("changed_shards") == 41,
              f"changed={dr.get('changed_shards')} (expected 41) "
              f"elapsed={dt_drain:.1f}s")
        failed_d = [r for r in dr.get("results", [])
                    if r.get("status") != "migrated"]
        check("every drained shard migrated", not failed_d,
              f"failed={failed_d[:3]}")
        st, ring23 = http("GET", f"{GW_URL}/api/ring")
        check("members now node-2,node-3",
              ring23.get("members") == ["node-2", "node-3"],
              str(ring23.get("members")))
        st, recon23 = http("GET", f"{GW_URL}/api/reconcile", timeout=120)
        s23 = recon23.get("summary", {})
        check("reconcile after drain: no mismatches",
              recon23.get("ok") is True and s23.get("mismatch_packages") == 0,
              json.dumps(s23, ensure_ascii=False)[:600])
        counts23 = s23.get("active_node_live_counts", {})
        check("node-2 and node-3 each hold non-empty live subsets",
              counts23.get("node-2", 0) > 0 and counts23.get("node-3", 0) > 0,
              str(counts23))
        st, n1stats = http("GET", f"http://127.0.0.1:{N1_PORT}/health")
        check("drained node-1 volume has no shard copies left (purged)",
              n1stats.get("live_packages") == 0
              and n1stats.get("shard_count") == 0,
              f"stats={json.dumps(n1stats, ensure_ascii=False)[:300]}")

        print(f"\n  ... letting concurrent load run {SETTLE_DRAIN}s on 2 nodes ...",
              flush=True)
        time.sleep(SETTLE_DRAIN)
        st, lgstat2 = http("GET", f"{LG_URL}/status")
        c = lgstat2.get("counters", {})
        check("loadgen had no exhausted infra failures",
              c.get("infra_exhausted", 0) == 0, f"counters={c}")
        check("loadgen recorded no violations",
              lgstat2.get("violation_count", 0) == 0,
              f"violations={lgstat2.get('violations')[:5]}")

        section("PHASE 6 — stop the drained node-1 container (process SIGTERM)")
        node1.stop(grace=8)
        node1 = None
        time.sleep(2)
        check("node1 port closed after stop", _port_closed(N1_PORT),
              "connection refused expected")
        st, h = http("GET", f"{GW_URL}/api/health", timeout=10)
        check("gateway still healthy after node1 stop", st == 200 and h.get("ok"),
              str(h)[:200])
        st, ring_final = http("GET", f"{GW_URL}/api/ring")
        check("ring still {node-2,node-3} after node1 stop",
              ring_final.get("members") == ["node-2", "node-3"],
              str(ring_final.get("members")))

        section("PHASE 7 — independent verifier module (same command as Compose verifier)")
        ver = subprocess.run(
            [sys.executable, "-m", "edgehash.verify", GW_URL, LG_URL],
            cwd=str(ROOT), env=base_env(), capture_output=True, text=True,
            timeout=420)
        print(ver.stdout, flush=True)
        if ver.returncode != 0:
            print("VERIFIER STDERR:", ver.stderr[-3000:])
            print("--- loadgen log tail ---\n", lg.tail(40))
            print("--- gateway log tail ---\n", gw.tail(40))
        check("edgehash.verify exits 0", ver.returncode == 0,
              f"rc={ver.returncode}")

        section("PHASE 8 — web console assets served by gateway")
        for path, needle in [("/", "EdgeHash"), ("/app.js", "sha256Js"),
                             ("/styles.css", "node-card")]:
            try:
                with urllib.request.urlopen(GW_URL + path, timeout=10) as r:
                    body = r.read().decode("utf-8", "replace")
                    check(f"static {path} 200 + content",
                          r.status == 200 and needle in body,
                          f"status={r.status} len={len(body)}")
            except Exception as exc:
                check(f"static {path}", False, repr(exc))

        return finish()
    finally:
        section("TEARDOWN — stopping spawned processes")
        for p in reversed(procs):
            try:
                p.stop(grace=6)
                print(f"  stopped {p.name}", flush=True)
            except Exception as exc:
                print(f"  stop {p.name} error: {exc}", flush=True)


def _port_closed(port: int) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.0)
    try:
        s.connect(("127.0.0.1", port))
        return False
    except OSError:
        return True
    finally:
        s.close()


def run_fdt_scenario(gateway_url: str) -> dict:
    """Exercise FDT quarantine writes and a cross-shard overlay build.

    The base and overlay package ids are chosen so they map to different
    shards (and therefore different owners) under the initial ring, proving
    the build pulls two live packages across shard ownership.  The produced
    ``.dtb`` is then used as the base for a second stack, proving the output
    is itself a reusable base.
    """
    sys.path.insert(0, str(ROOT))
    from edgehash import ring
    from edgehash.fdt import samples
    import hashlib

    placement = ring.placement_for_members(["node-1", "node-2"])
    base_id = overlay_id = None
    for index in range(1, 8):
        candidate = f"fdt-e2e-base{index}.dtb"
        for oindex in range(1, 8):
            overlay = f"fdt-e2e-sensor{oindex}.dtbo"
            if placement[ring.shard_of_key(candidate)] != \
                    placement[ring.shard_of_key(overlay)]:
                base_id, overlay_id = candidate, overlay
                break
        if base_id:
            break
    if not base_id:
        return {"ok": False, "detail": "no cross-shard base/overlay pair"}

    def put(pid, blob, req, expected=0):
        sha = hashlib.sha256(blob).hexdigest()
        req_obj = urllib.request.Request(
            gateway_url + f"/api/packages/{pid}", data=blob, method="PUT",
            headers={"X-Request-Id": req, "X-Expected-Version": str(expected),
                     "X-Sha256": sha,
                     "Content-Type": "application/octet-stream"})
        try:
            with urllib.request.urlopen(req_obj, timeout=30) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    st, body = put(base_id, samples.build_sample("base.dtb"),
                   f"e2e-base-{base_id}")
    if st != 200:
        return {"ok": False, "detail": f"base write {st}: {body}"}
    st, body = put(overlay_id, samples.build_sample("sensor.dtbo"),
                   f"e2e-overlay-{overlay_id}")
    if st != 200:
        return {"ok": False, "detail": f"overlay write {st}: {body}"}

    st, bad = put("fdt-e2e-bad.dtb", samples.build_sample("overlap.dtb"),
                  "e2e-bad-write")
    if st != 422 or (bad.get("error") or {}).get("reason") != "BLOCK_OVERLAP" \
            or (bad.get("error") or {}).get("offset") is None:
        return {"ok": False, "detail": f"bad blob not rejected: {st} {bad}"}
    try:
        with urllib.request.urlopen(
                gateway_url + "/api/packages/fdt-e2e-bad.dtb", timeout=10):
            return {"ok": False, "detail": "rejected blob became a package"}
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            return {"ok": False, "detail": f"bad pkg GET {exc.code}"}

    out_id = "fdt-e2e-out.dtb"
    payload = {"request_id": "e2e-build-1", "base_package_id": base_id,
               "base_version": 1, "overlays": [overlay_id],
               "output_package_id": out_id}
    st, build = http("POST", gateway_url + "/api/fdt/build", payload,
                     timeout=60)
    if st != 200 or not build.get("ok"):
        return {"ok": False, "detail": f"build failed {st}: {build}"}
    summary = build.get("fdt", {}).get("summary", {})
    if "sensor0" not in summary.get("symbols", {}) \
            or len(summary.get("reserve", [])) < 2:
        return {"ok": False, "detail": f"merge incomplete: {build['fdt']}"}
    st, replay = http("POST", gateway_url + "/api/fdt/build", payload,
                      timeout=60)
    if st != 200 or not replay.get("idempotent_replay") \
            or replay.get("sha256") != build.get("sha256"):
        return {"ok": False, "detail": f"replay mismatch: {st} {replay}"}
    st, conflict = http("POST", gateway_url + "/api/fdt/build",
                        dict(payload, output_package_id="fdt-e2e-other.dtb"),
                        timeout=60)
    if st != 409 or (conflict.get("error") or {}).get("code") != \
            "REQUEST_ID_CONFLICT":
        return {"ok": False, "detail": f"conflict not detected: {st}"}

    stack_id = "fdt-e2e-stacked.dtb"
    st, stack = http("POST", gateway_url + "/api/fdt/build", {
        "request_id": "e2e-build-2", "base_package_id": out_id,
        "base_version": 1, "overlays": [overlay_id],
        "output_package_id": stack_id}, timeout=60)
    if st != 200 or not stack.get("ok"):
        return {"ok": False, "detail": f"stack build failed {st}: {stack}"}
    st, detail = http("GET", gateway_url + f"/api/fdt/packages/{stack_id}")
    if st != 200 or not detail.get("parsed"):
        return {"ok": False, "detail": f"stack detail {st}: {detail}"}
    return {"ok": True,
            "detail": f"base={base_id}@{build['fdt']['base_version']} "
                      f"overlay={overlay_id} -> {out_id} v{build['version']} "
                      f"then stacked -> {stack_id} v{stack['version']}"}


def finish() -> int:
    section(f"RESULT — {passes} checks passed, {len(failures)} failed")
    if failures:
        for f in failures:
            print("  - " + f)
        print("LOCAL E2E: FAIL")
        return 1
    print("LOCAL E2E: PASS — all scenario invariants verified")
    print(f"artifacts/logs under {RUNTIME}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
