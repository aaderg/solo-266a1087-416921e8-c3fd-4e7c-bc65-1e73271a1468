#!/usr/bin/env python3
"""HTTP-level semantic smoke test for the EdgeHash public API.

Runs the exact write/delete/idempotency/CAS rules from the task against a
running gateway (local native stack or Docker Compose published port):

    python3 tools/api_smoke.py [http://127.0.0.1:8080]

Stdlib only. Exits non-zero on the first violated invariant.
"""

import hashlib
import json
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid

BASE = sys.argv[1].rstrip("/") if len(sys.argv) > 1 else "http://127.0.0.1:8080"
FAILS = []
PASSES = 0


def check(name, condition, detail=""):
    global PASSES
    if condition:
        PASSES += 1
        print(f"  PASS  {name} {detail}")
    else:
        FAILS.append(f"{name}: {detail}")
        print(f"  FAIL  {name} {detail}")


def call(method, path, headers=None, body=None, timeout=30):
    url = BASE + path
    req = urllib.request.Request(url, data=body, headers=headers or {},
                                 method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            hdrs = {k: v for k, v in resp.getheaders()}
            try:
                return resp.status, hdrs, json.loads(raw.decode())
            except Exception:
                return resp.status, hdrs, raw
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            return exc.code, {k: v for k, v in exc.headers.items()}, \
                json.loads(raw.decode())
        except Exception:
            return exc.code, {}, raw


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def enc(pid: str) -> str:
    return urllib.parse.quote(pid, safe="")


import urllib.parse  # noqa: E402

print(f"EdgeHash API smoke against {BASE}")

status, _, health = call("GET", "/api/health")
check("gateway_health", status == 200 and health.get("ok"), str(health)[:120])

pid = f"smoke-{int(time.time())}-{uuid.uuid4().hex[:6]}"
path = f"/api/packages/{enc(pid)}"
body1 = b"edge config package v1 contents\n" + b"a" * 128
sha1 = sha(body1)
req_create = f"smoke-create-{uuid.uuid4().hex}"

# 1. create with request id + expected 0 + correct digest
st, hdr, rc = call("PUT", path, {
    "X-Request-Id": req_create, "X-Expected-Version": "0",
    "X-Sha256": sha1, "Content-Type": "application/octet-stream"}, body1)
check("create_v1", st == 200 and rc.get("version") == 1
      and rc.get("action") == "created" and rc.get("node_id"),
      f"status={st} rc={rc}")
owner = rc.get("node_id")
check("response_carries_owner", bool(hdr.get("X-Owner-Node") or owner),
      f"header={hdr.get('X-Owner-Node')} body={owner}")

# 2. same request id + same params -> original receipt
st, _, rc2 = call("PUT", path, {
    "X-Request-Id": req_create, "X-Expected-Version": "0",
    "X-Sha256": sha1, "Content-Type": "application/octet-stream"}, body1)
check("idempotent_replay_original",
      st == 200 and rc2.get("idempotent_replay") is True
      and rc2.get("version") == 1 and rc2.get("action") == "created"
      and rc2.get("sha256") == sha1 and rc2.get("node_id") == owner,
      f"rc={rc2}")

# 3. same request id, different parameters -> conflict, state preserved
body_other = b"completely different bytes" * 5
st, _, rc3 = call("PUT", path, {
    "X-Request-Id": req_create, "X-Expected-Version": "0",
    "X-Sha256": sha(body_other), "Content-Type": "application/octet-stream"},
    body_other)
check("same_req_diff_params_conflict",
      st == 409 and rc3.get("error", {}).get("code") == "REQUEST_ID_CONFLICT",
      f"status={st} rc={rc3}")

# 4. bad claimed digest -> 422 and state untouched
st, _, rc4 = call("PUT", path, {
    "X-Request-Id": f"smoke-badsha-{uuid.uuid4().hex}",
    "X-Expected-Version": "1", "X-Sha256": "0" * 64,
    "Content-Type": "application/octet-stream"}, body1)
check("bad_digest_rejected",
      st == 422 and rc4.get("error", {}).get("code") == "BAD_SHA256",
      f"status={st} rc={rc4}")
st, _, meta = call("GET", path)
check("state_still_v1", st == 200 and meta["package"]["version"] == 1
      and meta["package"]["sha256"] == sha1, f"meta={meta}")

# 5. wrong expected version
body2 = body1 + b"v2"
st, _, rc5 = call("PUT", path, {
    "X-Request-Id": f"smoke-wrongexp-{uuid.uuid4().hex}",
    "X-Expected-Version": "99", "X-Sha256": sha(body2),
    "Content-Type": "application/octet-stream"}, body2)
check("version_mismatch_rejected",
      st == 409 and rc5.get("error", {}).get("code") == "VERSION_MISMATCH"
      and rc5["error"].get("current_version") == 1, f"rc={rc5}")

# 6. expected 0 on a live package rejected
st, _, rc6 = call("PUT", path, {
    "X-Request-Id": f"smoke-zero-live-{uuid.uuid4().hex}",
    "X-Expected-Version": "0", "X-Sha256": sha(body2),
    "Content-Type": "application/octet-stream"}, body2)
check("expected_zero_on_live_rejected",
      st == 409 and rc6.get("error", {}).get("code") == "VERSION_MISMATCH",
      f"rc={rc6}")

# 7. concurrent same-version competition: exactly one winner
winners = []
losers = []
race_lock = threading.Lock()


def racer(i):
    body = f"race-payload-{i}-".encode() * 16
    st, r = None, None
    for attempt in range(5):
        try:
            st, _, r = call("PUT", path, {
                "X-Request-Id": f"smoke-race-{uuid.uuid4().hex}-{i}",
                "X-Expected-Version": "1", "X-Sha256": sha(body),
                "Content-Type": "application/octet-stream"}, body)
            break
        except OSError:
            # Burst accept reset; retry with a fresh connection/request.
            time.sleep(0.02 * (attempt + 1))
    with race_lock:
        if st == 200:
            winners.append(r.get("version"))
        elif st is not None:
            losers.append((st, r.get("error", {}).get("code") if isinstance(r, dict) else None))
        else:
            losers.append((0, "TRANSPORT_RESET"))


threads = [threading.Thread(target=racer, args=(i,)) for i in range(32)]
for t in threads:
    t.start()
for t in threads:
    t.join()
check("same_version_race_single_winner", sorted(winners) == [2]
      and len(losers) == 31
      and all(code == "VERSION_MISMATCH" for _, code in losers),
      f"winners={winners} loser_codes={set(c for _, c in losers)}")

# 8. correct conditional update to v3
body3 = body2 + b"v3"
st, _, rc8 = call("PUT", path, {
    "X-Request-Id": f"smoke-update-v2-{uuid.uuid4().hex}",
    "X-Expected-Version": "2", "X-Sha256": sha(body3),
    "Content-Type": "application/octet-stream"}, body3)
check("conditional_update_v3", st == 200 and rc8.get("version") == 3, f"rc={rc8}")

# 9. blob read verifies bytes + headers
st, hdr, blob = call("GET", f"{path}/blob")
check("blob_read_verified", st == 200 and isinstance(blob, bytes)
      and sha(blob) == sha(body3) and hdr.get("X-Sha256") == sha(body3)
      and hdr.get("X-Pkg-Version") == "3", f"status={st}")

# 10. delete with wrong version then correct version
st, _, rc10a = call("DELETE", path, {
    "X-Request-Id": f"smoke-del-wrong-{uuid.uuid4().hex}",
    "X-Expected-Version": "99"})
check("delete_wrong_version_rejected",
      st == 409 and rc10a["error"]["code"] == "VERSION_MISMATCH", f"rc={rc10a}")

req_delete = f"smoke-delete-{uuid.uuid4().hex}"
st, _, rc10 = call("DELETE", path, {
    "X-Request-Id": req_delete, "X-Expected-Version": "3"})
check("delete_v3", st == 200 and rc10.get("action") == "deleted"
      and rc10.get("version") == 3, f"rc={rc10}")
st, _, gone = call("GET", f"{path}/blob")
check("deleted_blob_not_served",
      st in (404, 410) and gone.get("error", {}).get("code")
      in ("PACKAGE_DELETED", "PACKAGE_NOT_FOUND"), f"status={st} body={gone}")
st, _, meta_d = call("GET", path)
check("tombstone_keeps_last_version",
      st == 200 and meta_d["package"]["status"] == "deleted"
      and meta_d["package"]["version"] == 3, f"meta={meta_d}")

# 11. recreate with expected 0 -> version continues at 4
body4 = b"recreated-after-delete-" * 16
st, _, rc11 = call("PUT", path, {
    "X-Request-Id": f"smoke-recreate-{uuid.uuid4().hex}",
    "X-Expected-Version": "0", "X-Sha256": sha(body4),
    "Content-Type": "application/octet-stream"}, body4)
check("recreate_continues_version_v4",
      st == 200 and rc11.get("action") == "recreated"
      and rc11.get("version") == 4, f"rc={rc11}")

# 12. replay the OLD delete request now that package is live at v4
st, _, rc12 = call("DELETE", path, {
    "X-Request-Id": req_delete, "X-Expected-Version": "3"})
check("old_delete_request_returns_original_receipt",
      st == 200 and rc12.get("idempotent_replay") is True
      and rc12.get("action") == "deleted" and rc12.get("version") == 3
      and rc12.get("node_id") == owner, f"rc={rc12} owner={owner}")

# 13. old create request still returns original v1 receipt
st, _, rc13 = call("PUT", path, {
    "X-Request-Id": req_create, "X-Expected-Version": "0",
    "X-Sha256": sha1, "Content-Type": "application/octet-stream"}, body1)
check("old_create_request_still_valid",
      st == 200 and rc13.get("idempotent_replay") is True
      and rc13.get("version") == 1, f"rc={rc13}")

# 14. package list includes the smoke package with current v4 live
st, _, listing = call("GET", "/api/packages?prefix=" + enc(pid))
rows = [p for p in listing.get("packages", []) if p["id"] == pid]
check("listed_with_current_state", st == 200 and len(rows) == 1
      and rows[0]["version"] == 4 and rows[0]["status"] == "live",
      f"rows={rows}")

print(f"\n{ PASSES } checks passed, {len(FAILS)} failed")
if FAILS:
    for f in FAILS:
        print("  - " + f)
    sys.exit(1)
print("SMOKE PASS")
