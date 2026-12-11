import os
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from edgehash import ring
from edgehash.store import NodeStore, StoreError, sha256_hex


class RingTests(unittest.TestCase):
    def test_deterministic(self):
        a = ring.placement_for_members(["node-1", "node-2"])
        b = ring.placement_for_members(["node-1", "node-2"])
        self.assertEqual(a, b)
        self.assertEqual(len(a), ring.SHARD_COUNT)

    def test_every_shard_has_owner_and_members_valid(self):
        p = ring.placement_for_members(["a", "b", "c"])
        self.assertEqual(set(p.values()), {"a", "b", "c"})

    def test_scale_delta_only_new_node(self):
        old = ["node-1", "node-2"]
        new = ["node-1", "node-2", "node-3"]
        delta = ring.placement_delta(old, new)
        self.assertTrue(0 < len(delta) < ring.SHARD_COUNT)
        for s, o, n in delta:
            self.assertEqual(o, ring.placement_for_members(old)[s])
            self.assertEqual(n, "node-3")
            self.assertNotEqual(o, n)

    def test_drain_moves_all_removed_node_shards(self):
        after_scale = ["node-1", "node-2", "node-3"]
        after_drain = ["node-2", "node-3"]
        p3 = ring.placement_for_members(after_scale)
        delta = ring.placement_delta(after_scale, after_drain)
        moved = {s for s, _, _ in delta}
        n1_shards = {s for s, o in p3.items() if o == "node-1"}
        self.assertEqual(moved, n1_shards)
        for s, o, n in delta:
            self.assertIn(n, ("node-2", "node-3"))

    def test_key_to_shard_stable(self):
        self.assertEqual(ring.shard_of_key("cfg-00001"),
                         ring.shard_of_key("cfg-00001"))


class StoreSemanticsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="edgehash-test-")
        self.store = NodeStore(self.tmp, "node-1")
        self.shard = ring.shard_of_key("pkg-a")
        self.body = b"hello edge config package" * 4
        self.sha = sha256_hex(self.body)

    def put(self, pid="pkg-a", req="r1", expected=0, body=None,
            sha=None, shard=None):
        body = self.body if body is None else body
        if sha is None:
            sha = sha256_hex(body)
        return self.store.put_package(shard or self.shard, pid, body, sha,
                                      req, expected)

    def test_create_advances_to_version_1(self):
        status, rc = self.put()
        self.assertEqual(status, 200)
        self.assertEqual(rc["version"], 1)
        self.assertEqual(rc["action"], "created")
        self.assertEqual(rc["node_id"], "node-1")

    def test_bad_digest_rejects_and_preserves(self):
        self.put(req="r1")
        with self.assertRaises(StoreError) as cm:
            self.put(req="r2", expected=1, sha="0" * 64)
        self.assertEqual(cm.exception.code, "BAD_SHA256")
        rec = self.store.get_record(self.shard, "pkg-a")
        self.assertEqual(rec["version"], 1)
        self.assertEqual(rec["status"], "live")

    def test_version_mismatch_rejects(self):
        self.put(req="r1")
        with self.assertRaises(StoreError) as cm:
            self.put(req="r2", expected=5)
        self.assertEqual(cm.exception.code, "VERSION_MISMATCH")
        self.assertEqual(cm.exception.extra["current_version"], 1)

    def test_conditional_update_increments(self):
        self.put(req="r1")
        body2 = self.body + b"v2"
        _, rc = self.put(req="r2", expected=1, body=body2)
        self.assertEqual(rc["version"], 2)
        self.assertEqual(rc["action"], "updated")
        record, blob = self.store.get_blob(self.shard, "pkg-a")
        self.assertEqual(blob, body2)
        self.assertEqual(record["sha256"], sha256_hex(body2))

    def test_idempotent_same_req_same_params_returns_original(self):
        _, rc1 = self.put(req="dup", expected=0)
        _, rc2 = self.put(req="dup", expected=0)
        self.assertTrue(rc2["idempotent_replay"])
        for key in ("version", "action", "sha256", "size", "node_id",
                    "shard"):
            self.assertEqual(rc2[key], rc1[key], key)

    def test_same_req_different_params_conflicts(self):
        self.put(req="dup", body=b"one")
        with self.assertRaises(StoreError) as cm:
            self.put(req="dup", body=b"two-different-bytes")
        self.assertEqual(cm.exception.code, "REQUEST_ID_CONFLICT")
        # Original state untouched.
        rec = self.store.get_record(self.shard, "pkg-a")
        self.assertEqual(rec["sha256"], sha256_hex(b"one"))

    def test_concurrent_same_version_single_winner(self):
        self.put(req="init")
        results = []
        errors = []

        def worker(i):
            body = f"payload-{i}".encode() * 10
            try:
                _, rc = self.store.put_package(
                    self.shard, "pkg-a", body, sha256_hex(body),
                    f"race-{i}", 1)
                results.append(rc["version"])
            except StoreError as exc:
                errors.append(exc.code)

        threads = [threading.Thread(target=worker, args=(i,))
                   for i in range(32)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sorted(results), [2])
        self.assertEqual(len(errors), 31)
        self.assertTrue(all(c == "VERSION_MISMATCH" for c in errors))
        rec = self.store.get_record(self.shard, "pkg-a")
        self.assertEqual(rec["version"], 2)

    def test_delete_tombstone_and_recreate_continues_version(self):
        self.put(req="c1")                       # v1
        # expected=0 while the package is live must be rejected.
        with self.assertRaises(StoreError) as cm0:
            self.put(req="bad0-live", expected=0)
        self.assertEqual(cm0.exception.code, "VERSION_MISMATCH")
        body2 = self.body + b"x"
        self.put(req="u1", expected=1, body=body2)  # v2
        status, drc = self.store.delete_package(self.shard, "pkg-a",
                                                "d1", 2)
        self.assertEqual(drc["action"], "deleted")
        self.assertEqual(drc["version"], 2)
        rec = self.store.get_record(self.shard, "pkg-a")
        self.assertEqual(rec["status"], "deleted")
        self.assertEqual(rec["version"], 2)
        with self.assertRaises(StoreError) as cm:
            self.store.get_blob(self.shard, "pkg-a")
        self.assertEqual(cm.exception.code, "PACKAGE_DELETED")
        # Recreate with expected 0 continues at v3.
        body3 = b"reborn" * 8
        _, rrc = self.put(req="r1", expected=0, body=body3)
        self.assertEqual(rrc["action"], "recreated")
        self.assertEqual(rrc["version"], 3)
        record, blob = self.store.get_blob(self.shard, "pkg-a")
        self.assertEqual(blob, body3)

    def test_delete_idempotent_replay_after_recreate(self):
        self.put(req="c1")
        _, d = self.store.delete_package(self.shard, "pkg-a", "d1", 1)
        self.put(req="r1", expected=0, body=b"new")
        _, replay = self.store.delete_package(self.shard, "pkg-a", "d1", 1)
        self.assertTrue(replay["idempotent_replay"])
        self.assertEqual(replay["action"], "deleted")
        self.assertEqual(replay["version"], 1)

    def test_export_import_roundtrip(self):
        self.put(req="c1")
        body2 = self.body + b"v2"
        self.put(req="u1", expected=1, body=body2)
        self.store.delete_package(self.shard, "pkg-a", "d1", 2)
        self.put(req="r1", expected=0, body=b"reborn")
        bundle = self.store.export_shard(self.shard)
        self.assertEqual(bundle["manifest"]["package_records"], 1)
        self.assertEqual(bundle["manifest"]["request_records"], 4)
        dest = NodeStore(tempfile.mkdtemp(prefix="edgehash-dest-"), "node-3")
        imp = dest.import_shard(self.shard, "mig-1", bundle)
        self.assertEqual(imp["manifest"]["package_records"], 1)
        rec, blob = dest.get_blob(self.shard, "pkg-a")
        self.assertEqual(rec["version"], 3)
        self.assertEqual(blob, b"reborn")
        # Replaying an old request against imported log returns original.
        _, rc = dest.put_package(self.shard, "pkg-a", self.body,
                                 self.sha, "c1", 0)
        self.assertTrue(rc["idempotent_replay"])
        self.assertEqual(rc["version"], 1)
        # Source purge leaves no copy.
        self.store.commit_move(self.shard, "mig-1")
        stats = self.store.stats()
        self.assertEqual(stats["shard_count"], 0)

    def test_concurrent_reads_during_mutations_never_see_torn_blob(self):
        """Readers under the shard lock must see a consistent record+blob."""
        self.put(req="seed")  # v1 live

        stop = threading.Event()
        bad_errors = []
        read_count = [0]
        read_lock = threading.Lock()

        def reader():
            while not stop.is_set():
                try:
                    _record, body = self.store.get_blob(self.shard, "pkg-a")
                    # get_blob already verifies SHA-256; double-check.
                    self.assertEqual(sha256_hex(body),
                                     _record["sha256"])
                    with read_lock:
                        read_count[0] += 1
                except StoreError as exc:
                    # PACKAGE_DELETED is a legitimate crossing with a delete;
                    # BLOB_MISSING/CORRUPT must never escape the lock.
                    if exc.code in ("BLOB_MISSING", "BLOB_CORRUPT",
                                    "BLOB_MISSING"):
                        bad_errors.append(exc.code)
                    elif exc.code != "PACKAGE_DELETED":
                        bad_errors.append(exc.code)

        def writer(seed: int):
            version = 1
            i = 0
            while not stop.is_set():
                i += 1
                body = f"race-writer-{seed}-{i}".encode() * 8
                try:
                    if i % 7 == 0:
                        self.store.delete_package(
                            self.shard, "pkg-a", f"dw-{seed}-{i}", version)
                        # Recreate immediately with expected 0.
                        _, rc = self.store.put_package(
                            self.shard, "pkg-a", body, sha256_hex(body),
                            f"rw-{seed}-{i}", 0)
                        version = rc["version"]
                    else:
                        _, rc = self.store.put_package(
                            self.shard, "pkg-a", body, sha256_hex(body),
                            f"uw-{seed}-{i}", version)
                        version = rc["version"]
                except StoreError as exc:
                    if exc.code == "VERSION_MISMATCH":
                        version = exc.extra.get("current_version", version)
                    else:
                        bad_errors.append(f"writer:{exc.code}")

        readers = [threading.Thread(target=reader) for _ in range(8)]
        writers = [threading.Thread(target=writer, args=(w,))
                   for w in range(4)]
        for t in readers + writers:
            t.start()
        time.sleep(3.0)
        stop.set()
        for t in readers + writers:
            t.join(timeout=10)
        self.assertFalse(bad_errors, f"unexpected store errors: {bad_errors[:5]}")
        self.assertGreater(read_count[0], 50)

    def test_fence_drains_and_blocks(self):
        self.put(req="c1")
        self.store.fence_shard(self.shard, "mid")
        with self.assertRaises(StoreError) as cm:
            self.put(req="c2", expected=1, body=b"x" * 10)
        self.assertEqual(cm.exception.code, "SHARD_FENCED")
        bundle = self.store.export_shard(self.shard)
        self.assertEqual(bundle["manifest"]["live_packages"], 1)
        self.store.unfence_shard(self.shard, "mid")
        _, rc = self.put(req="c2", expected=1, body=b"x" * 10)
        self.assertEqual(rc["version"], 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
