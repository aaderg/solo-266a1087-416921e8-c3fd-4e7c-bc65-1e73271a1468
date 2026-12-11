"""Command-line client for the gateway admin/API surface.

Used by ``scripts/demo.sh`` inside the gateway container (so no curl is
needed on the host) and usable directly on a host with the package tree::

    python -m edgehash.ctl wait-health
    python -m edgehash.ctl ring
    python -m edgehash.ctl scale-out node-3
    python -m edgehash.ctl drain node-1
    python -m edgehash.ctl reconcile
    python -m edgehash.ctl fdt-list
    python -m edgehash.ctl fdt-seed
    python -m edgehash.ctl fdt-build req-1 board.dtb 1 board-next.dtb sensor.dtbo
    python -m edgehash.ctl fdt-validate board-next.dtb 2

The commands call the exact same HTTP endpoints as the web console buttons.
"""

from __future__ import annotations

import json
import sys
import time
from typing import Any, Dict, Optional

from .httputil import TransportError, env, json_request, request


def base_url() -> str:
    return (env("GATEWAY_URL", "http://127.0.0.1:8080")
            or "http://127.0.0.1:8080").rstrip("/")


def print_json(value: Any, compact: bool = False) -> None:
    if compact:
        print(json.dumps(value, ensure_ascii=False, sort_keys=True))
    else:
        print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True))


def wait_health(timeout_s: float = 60.0) -> int:
    deadline = time.time() + timeout_s
    url = f"{base_url()}/api/health"
    while time.time() < deadline:
        try:
            resp = request("GET", url, timeout=5)
            if resp.status == 200 and resp.json().get("ok"):
                print_json(resp.json())
                return 0
        except TransportError:
            pass
        time.sleep(1.0)
    print(f"gateway not healthy within {timeout_s}s: {url}", file=sys.stderr)
    return 1


def get_path(path: str) -> int:
    try:
        resp = request("GET", f"{base_url()}{path}", timeout=180)
    except TransportError as exc:
        print(f"request failed: {exc}", file=sys.stderr)
        return 2
    print_json(resp.json() if resp.body else {})
    return 0 if resp.status < 400 else 1


def post_action(path: str, payload: Optional[Dict[str, Any]] = None,
                timeout: float = 300.0) -> int:
    try:
        resp = json_request("POST", f"{base_url()}{path}",
                            payload=payload or {}, timeout=timeout)
    except TransportError as exc:
        print(f"request failed: {exc}", file=sys.stderr)
        return 2
    try:
        data = resp.json()
    except Exception:
        data = {"raw": resp.body.decode("utf-8", "replace")}
    # Human-friendly summary before the full report.
    if isinstance(data, dict) and "rebalance" in data:
        rb = data["rebalance"]
        print(f"rebalance ok={rb.get('ok')} action={rb.get('action')} "
              f"node={rb.get('node_id')} changed_shards="
              f"{rb.get('changed_shards')} members_after="
              f"{rb.get('members_after')}")
        for item in rb.get("results", []):
            print(f"  shard {item.get('shard'):>3}: {item.get('from')} -> "
                  f"{item.get('to')} [{item.get('status')}] "
                  f"live={item.get('live_packages')} "
                  f"reqs={item.get('request_records')} "
                  f"bytes={item.get('live_bytes')}"
                  + (f" ERROR={item.get('error')}"
                     if item.get("status") == "failed" else ""))
    print_json(data)
    return 0 if resp.status < 400 else 1


def main(argv: Optional[list[str]] = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    if not argv:
        print(__doc__)
        return 2
    cmd = argv[0]
    args = argv[1:]
    if cmd == "wait-health":
        return wait_health(float(args[0]) if args else 60.0)
    if cmd == "ring":
        return get_path("/api/ring")
    if cmd == "reconcile":
        return get_path("/api/reconcile")
    if cmd == "health":
        return get_path("/api/health")
    if cmd == "scale-out":
        node = args[0] if args else "node-3"
        return post_action("/api/cluster/scale-out", {"node_id": node})
    if cmd == "drain":
        node = args[0] if args else "node-1"
        return post_action("/api/cluster/drain", {"node_id": node})
    if cmd == "packages":
        qs = f"?limit={args[0]}" if args else ""
        return get_path(f"/api/packages{qs}")
    if cmd == "fdt-list":
        return get_path("/api/fdt/packages")
    if cmd == "fdt-validate":
        if not args:
            print("usage: fdt-validate <package_id> [version]", file=sys.stderr)
            return 2
        qs = f"?version={args[1]}" if len(args) > 1 else ""
        return get_path(f"/api/fdt/validate/{args[0]}{qs}")
    if cmd == "fdt-seed":
        return post_action("/api/fdt/seed",
                           {"request_id": args[0] if args else "seed-ctl"})
    if cmd == "fdt-build":
        # fdt-build <req-id> <base> <base-version> <out> <overlay> [overlay...]
        if len(args) < 5:
            print("usage: fdt-build <req> <base.dtb> <base_version> "
                  "<out.dtb> <overlay.dtbo> [overlay.dtbo...]", file=sys.stderr)
            return 2
        req, base, version, out = args[0], args[1], args[2], args[3]
        overlays = args[4:]
        return post_action("/api/fdt/build", {
            "request_id": req, "base_package_id": base,
            "base_version": int(version), "output_package_id": out,
            "overlays": overlays})
    print(f"unknown command: {cmd}", file=sys.stderr)
    print("commands: wait-health|ring|health|reconcile|scale-out [node]|"
          "drain [node]|packages [limit]|fdt-list|"
          "fdt-validate <pkg> [version]|fdt-seed [request-id]|"
          "fdt-build <req> <base.dtb> <ver> <out.dtb> <overlay.dtbo>...",
          file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
