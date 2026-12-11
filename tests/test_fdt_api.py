"""HTTP-level tests for the FDT API surface against a real gateway + nodes.

Spawns two node_server processes and a gateway (no Docker), then exercises:

* quarantine writes of compliant and malformed blobs (reason + offset);
* builds from a live .dtb base and .dtbo overlays (create + in-place bump);
* request-id idempotency / conflict and pinned-version / deleted-base 409s;
* persistence of the request log across a gateway restart;
* the console's FDT endpoints and static assets.
"""

import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from edgehash.fdt import model, samples  # noqa: E402


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _wait(url: str, timeout: float = 30.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.1)
    return False


def _call(base: str, method: str, path: str, headers=None, body=None,
          timeout=60):
    req = urllib.request.Request(base + path, data=body, method=method,
                                 headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            try:
                return resp.status, dict(resp.headers), json.loads(raw)
            except (json.JSONDecodeError, UnicodeDecodeError):
                return resp.status, dict(resp.headers), raw
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            return exc.code, dict(exc.headers), json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return exc.code, dict(exc.headers), raw


class FdtStack:
    def __init__(self):
        self.tmp = tempfile.mkdtemp(prefix="edgehash-fdt-")
        self.ports = {name: _free_port() for name in
                      ("gw", "n1", "n2", "lg")}
        self.procs = []

    def env(self, **overrides):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT)
        env["PYTHONUNBUFFERED"] = "1"
        env.update(overrides)
        return env

    def spawn(self, args, **env):
        log = open(os.path.join(self.tmp, f"{args[-1]}.log"), "wb")
        proc = subprocess.Popen(args, cwd=str(ROOT), env=self.env(**env),
                                stdout=log, stderr=subprocess.STDOUT,
                                start_new_session=True)
        self.procs.append((proc, log))
        return proc

    def start(self):
        for nid, key in (("node-1", "n1"), ("node-2", "n2")):
            self.spawn([sys.executable, "-m", "edgehash.node_server"],
                       NODE_ID=nid, NODE_PORT=str(self.ports[key]),
                       NODE_HOST="127.0.0.1",
                       DATA_DIR=os.path.join(self.tmp, nid))
        ok = all(_wait(f"http://127.0.0.1:{self.ports[k]}/health")
                 for k in ("n1", "n2"))
        assert ok, "nodes did not start"
        self.start_gateway()
        ok = _wait(self.url + "/api/health")
        assert ok, "gateway did not start"

    @property
    def url(self):
        return f"http://127.0.0.1:{self.ports['gw']}"

    def start_gateway(self):
        node_urls = ",".join(
            f"{nid}=http://127.0.0.1:{self.ports[k]}"
            for nid, k in (("node-1", "n1"), ("node-2", "n2")))
        self.spawn([sys.executable, "-m", "edgehash.gateway"],
                   HTTP_HOST="127.0.0.1", HTTP_PORT=str(self.ports["gw"]),
                   STATE_DIR=os.path.join(self.tmp, "gw"),
                   NODE_URLS=node_urls,
                   INITIAL_MEMBERS="node-1,node-2",
                   LOADGEN_URL=f"http://127.0.0.1:{self.ports['lg']}",
                   PROBE_INTERVAL_SECONDS="60",
                   AUTO_START_CONTAINERS="0",
                   DOCKER_SOCK=os.path.join(self.tmp, "no.sock"))

    def stop_gateway(self):
        proc = self.procs.pop()
        try:
            os.killpg(os.getpgid(proc[0].pid), signal.SIGTERM)
            proc[0].wait(timeout=5)
        except Exception:
            pass
        proc[1].close()

    def stop(self):
        for proc, log in reversed(self.procs):
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                proc.wait(timeout=5)
            except Exception:
                pass
            log.close()


class FdtApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stack = FdtStack()
        cls.stack.start()

    @classmethod
    def tearDownClass(cls):
        cls.stack.stop()

    # ------------------------------------------------------------- helpers
    def put(self, pid, blob, req, expected=0, sha=None):
        sha = sha or hashlib.sha256(blob).hexdigest()
        return _call(self.stack.url, "PUT", f"/api/packages/{pid}", {
            "X-Request-Id": req, "X-Expected-Version": str(expected),
            "X-Sha256": sha,
            "Content-Type": "application/octet-stream"}, blob)

    def build(self, payload):
        return _call(self.stack.url, "POST", "/api/fdt/build",
                     {"Content-Type": "application/json"},
                     json.dumps(payload).encode())

    def install(self, pid, sample_name, req):
        blob = samples.build_sample(sample_name)
        status, _h, body = self.put(pid, blob, req)
        self.assertEqual(status, 200, body)
        return body

    def blob_of(self, pid):
        status, _h, blob = _call(self.stack.url, "GET",
                                  f"/api/packages/{pid}/blob")
        self.assertEqual(status, 200)
        return blob

    # -------------------------------------------------------------- tests
    def test_01_seed_and_list(self):
        status, _h, body = _call(
            self.stack.url, "POST", "/api/fdt/seed",
            {"Content-Type": "application/json"},
            json.dumps({"request_id": "seed-test"}).encode())
        self.assertEqual(status, 200, body)
        self.assertTrue(body["ok"], body)
        installed = {row["sample"]: row for row in body["installed"]}
        self.assertEqual(installed["base.dtb"]["valid"], True)
        self.assertEqual(installed["sensor.dtbo"]["valid"], True)
        self.assertEqual(installed["bad_magic.dtb"]["valid"], False)
        status, _h, listing = _call(self.stack.url, "GET",
                                     "/api/fdt/packages")
        self.assertEqual(status, 200)
        ids = {row["package_id"] for row in listing["packages"]}
        self.assertIn("fdt-sample-base.dtb", ids)
        self.assertIn("fdt-sample-sensor.dtbo", ids)

    def test_02_quarantine_rejects_bad_blob_with_reason_and_offset(self):
        blob = samples.build_sample("bad_token.dtb")
        status, _h, body = self.put("reject-token.dtb", blob, "rq-token")
        self.assertEqual(status, 422, body)
        err = body["error"]
        self.assertEqual(err["code"], "FDT_INVALID")
        self.assertEqual(err["reason"], "BAD_TOKEN")
        self.assertIsInstance(err["offset"], int)
        status, _h, missing = _call(self.stack.url, "GET",
                                     "/api/packages/reject-token.dtb")
        self.assertEqual(status, 404, missing)

    def test_03_quarantine_rejects_huge_declared_without_state(self):
        blob = samples.build_sample("huge_declared.dtb")
        status, _h, body = self.put("reject-huge.dtb", blob, "rq-huge")
        self.assertEqual(status, 422, body)
        self.assertEqual(body["error"]["reason"], "FDT_TOO_LARGE")
        status, _h, missing = _call(self.stack.url, "GET",
                                     "/api/packages/reject-huge.dtb")
        self.assertEqual(status, 404)

    def test_04_quarantine_accepts_valid_and_replays_rejection(self):
        blob = samples.build_sample("truncated.dtb")
        status, _h, body = self.put("replay-truncated.dtb", blob, "rq-replay")
        self.assertEqual(status, 422, body)
        status, _h, replay = self.put("replay-truncated.dtb", blob,
                                      "rq-replay")
        self.assertEqual(status, 422, replay)
        self.assertEqual(replay["error"]["code"], "TRUNCATED")
        # Conflicting parameters under the same request id.
        other = samples.build_sample("bad_magic.dtb")
        status, _h, conflict = self.put("replay-truncated.dtb", other,
                                        "rq-replay")
        self.assertEqual(status, 409, conflict)
        self.assertEqual(conflict["error"]["code"], "REQUEST_ID_CONFLICT")

    def test_05_build_creates_and_replays(self):
        self.install("t-base.dtb", "base.dtb", "t-base")
        self.install("t-sensor.dtbo", "sensor.dtbo", "t-sensor")
        payload = {
            "request_id": "tb1", "base_package_id": "t-base.dtb",
            "base_version": 1, "overlays": ["t-sensor.dtbo"],
            "output_package_id": "t-out.dtb"}
        status, _h, body = self.build(payload)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["version"], 1)
        fdt = body["fdt"]
        self.assertEqual(fdt["summary"]["symbols"]["sensor0"],
                         "/soc/i2c@2000/sensor@50")
        self.assertEqual(fdt["merge"]["reserve_added"], 1)
        self.assertEqual(fdt["merge"]["external_fixups_applied"], 1)
        # Byte-identical replay.
        status, _h, replay = self.build(payload)
        self.assertEqual(status, 200)
        self.assertTrue(replay["idempotent_replay"])
        self.assertEqual(replay["version"], 1)
        # Different params, same id -> conflict.
        payload2 = dict(payload, output_package_id="t-out-other.dtb")
        status, _h, conflict = self.build(payload2)
        self.assertEqual(status, 409)
        self.assertEqual(conflict["error"]["code"], "REQUEST_ID_CONFLICT")

    def test_06_build_in_place_bumps_version(self):
        self.install("t-bump.dtb", "base.dtb", "t-bump-a")
        self.install("t-bump.dtbo", "sensor.dtbo", "t-bump-b")
        payload = {"request_id": "tbk1", "base_package_id": "t-bump.dtb",
                   "base_version": 1, "overlays": ["t-bump.dtbo"],
                   "output_package_id": "t-bump.dtb"}
        status, _h, body = self.build(payload)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["version"], 2)
        self.assertEqual(body["action"], "updated")
        # A second in-place build at the new version advances again.
        payload["request_id"] = "tbk2"
        payload["base_version"] = 2
        status, _h, body = self.build(payload)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["version"], 3)
        status, _h, detail = _call(self.stack.url, "GET",
                                    "/api/fdt/packages/t-bump.dtb")
        self.assertEqual(status, 200)
        self.assertTrue(detail["parsed"])
        self.assertEqual(detail["summary"]["symbol_count"], 5)

    def test_07_build_rejects_wrong_base_version(self):
        self.install("t-ver.dtb", "base.dtb", "t-ver-a")
        self.install("t-ver.dtbo", "sensor.dtbo", "t-ver-b")
        status, _h, body = self.build({
            "request_id": "tv1", "base_package_id": "t-ver.dtb",
            "base_version": 9, "overlays": ["t-ver.dtbo"],
            "output_package_id": "t-ver-out.dtb"})
        self.assertEqual(status, 409, body)
        self.assertEqual(body["error"]["code"], "VERSION_MISMATCH")

    def test_08_build_rejects_non_dtb_base_and_deleted_base(self):
        self.install("t-kind.dtbo", "sensor.dtbo", "t-kind-a")
        status, _h, body = self.build({
            "request_id": "tk1", "base_package_id": "t-kind.dtbo",
            "base_version": 1, "overlays": ["t-kind.dtbo"],
            "output_package_id": "t-kind-out.dtb"})
        self.assertEqual(status, 409, body)
        self.assertEqual(body["error"]["code"], "BASE_NOT_DTB")

        self.install("t-del.dtb", "base.dtb", "t-del-a")
        self.install("t-del.dtbo", "sensor.dtbo", "t-del-b")
        status, _h, _body = _call(
            self.stack.url, "DELETE", "/api/packages/t-del.dtb",
            {"X-Request-Id": "t-del-d", "X-Expected-Version": "1"})
        self.assertEqual(status, 200)
        status, _h, body = self.build({
            "request_id": "td1", "base_package_id": "t-del.dtb",
            "base_version": 1, "overlays": ["t-del.dtbo"],
            "output_package_id": "t-del-out.dtb"})
        self.assertEqual(status, 409, body)
        self.assertEqual(body["error"]["code"], "BASE_DELETED")

    def test_08b_equal_length_overwrite_does_not_grow(self):
        from edgehash.fdt.model import DeviceTree, Node, Property, build
        base = DeviceTree(root=Node("", [], [
            Node("frag", [Property("target-path", b"/\x00")],
                 [Node("__overlay__", [
                     Property("model", b"Edge Board Rev B\x00")])])]))
        overlay_blob = build(base)
        self.install("t-eq.dtb", "base.dtb", "t-eq-a")
        status, _h, body = self.put("t-eq.dtbo", overlay_blob, "t-eq-b")
        self.assertEqual(status, 200, body)
        base_size = len(samples.build_sample("base.dtb"))
        status, _h, built = self.build({
            "request_id": "teq1", "base_package_id": "t-eq.dtb",
            "base_version": 1, "overlays": ["t-eq.dtbo"],
            "output_package_id": "t-eq-out.dtb"})
        self.assertEqual(status, 200, built)
        # Only the metadata (__symbols__ absent, no reserve change) may add to
        # the structure block; an equal-length overwrite alone keeps the byte
        # count identical.
        self.assertEqual(len(self.blob_of("t-eq-out.dtb")), base_size)

    def test_09_build_rejects_missing_symbol_overlay(self):
        self.install("t-fix.dtb", "base.dtb", "t-fix-a")
        bad = samples.build_sample("bad_fixup.dtbo")
        status, _h, body = self.put("t-badfix.dtbo", bad, "t-fix-b")
        # bad_fixup.dtbo is structurally valid; it is accepted as a package
        # and only fails when applied to this base.
        self.assertEqual(status, 200, body)
        status, _h, body = self.build({
            "request_id": "tf1", "base_package_id": "t-fix.dtb",
            "base_version": 1, "overlays": ["t-badfix.dtbo"],
            "output_package_id": "t-fix-out.dtb"})
        self.assertEqual(status, 422, body)
        self.assertEqual(body["error"]["reason"], "FIXUP_SYMBOL_MISSING")
        self.assertIsNotNone(body["error"]["offset"])

    def test_10_build_rejects_phandle_overflow(self):
        self.install("t-ovf.dtb", "base.dtb", "t-ovf-a")
        blob = samples.build_sample("phandle_overflow.dtbo")
        status, _h, body = self.put("t-ovf.dtbo", blob, "t-ovf-b")
        self.assertEqual(status, 200, body)
        status, _h, body = self.build({
            "request_id": "to1", "base_package_id": "t-ovf.dtb",
            "base_version": 1, "overlays": ["t-ovf.dtbo"],
            "output_package_id": "t-ovf-out.dtb"})
        self.assertEqual(status, 422, body)
        self.assertEqual(body["error"]["reason"], "PHANDLE_OVERFLOW")

    def test_11_request_log_persists_and_can_be_queried(self):
        status, _h, body = _call(self.stack.url, "GET",
                                  "/api/fdt/requests?limit=50")
        self.assertEqual(status, 200)
        ids = {row["request_id"] for row in body["requests"]}
        for expected in ("rq-token", "tb1", "tv1", "tk1", "td1", "tf1", "to1"):
            self.assertIn(expected, ids)
        rejected = [r for r in body["requests"] if r["status"] == "rejected"]
        self.assertTrue(rejected)
        self.assertTrue(any((r.get("error") or {}).get("offset") is not None
                            for r in rejected))

    def test_12_detail_exposes_tree_reserve_and_symbols(self):
        self.install("t-detail.dtb", "base.dtb", "t-detail-a")
        status, _h, body = _call(self.stack.url, "GET",
                                  "/api/fdt/packages/t-detail.dtb")
        self.assertEqual(status, 200, body)
        self.assertTrue(body["parsed"])
        self.assertIn("reserve", body["summary"])
        self.assertIn("uart", body["summary"]["symbols"])
        self.assertIn("tree", body["view"])
        # Invalid but stored package: detail reports the rejection.
        status, _h, bad = _call(self.stack.url, "GET",
                                 "/api/fdt/packages/fdt-sample-bad-magic.dtb")
        self.assertEqual(status, 200)
        self.assertFalse(bad["parsed"])
        self.assertEqual(bad["rejection"]["code"], "BAD_MAGIC")

    def test_13_console_assets_include_fdt_panel(self):
        for path, needle in (("/", "设备树 FDT"),
                             ("/app.js", "doFdtBuild"),
                             ("/styles.css", "fdt-panel")):
            status, _h, body = _call(self.stack.url, "GET", path)
            self.assertEqual(status, 200)
            text = body if isinstance(body, str) else body.decode("utf-8")
            self.assertIn(needle, text)

    def test_14_request_log_survives_gateway_restart(self):
        self.install("t-restart.dtb", "base.dtb", "t-restart-a")
        self.install("t-restart.dtbo", "sensor.dtbo", "t-restart-b")
        payload = {"request_id": "trs1", "base_package_id": "t-restart.dtb",
                   "base_version": 1, "overlays": ["t-restart.dtbo"],
                   "output_package_id": "t-restart-out.dtb"}
        status, _h, body = self.build(payload)
        self.assertEqual(status, 200, body)
        self.stack.stop_gateway()
        self.stack.start_gateway()
        self.assertTrue(_wait(self.stack.url + "/api/health"))
        status, _h, body = _call(self.stack.url, "GET",
                                  "/api/fdt/requests?limit=100")
        ids = {row["request_id"] for row in body["requests"]}
        self.assertIn("trs1", ids)
        status, _h, replay = self.build(payload)
        self.assertEqual(status, 200, replay)
        self.assertTrue(replay["idempotent_replay"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
