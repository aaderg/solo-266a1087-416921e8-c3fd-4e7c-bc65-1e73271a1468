"""EdgeHash: consistent-hash sharded edge configuration package platform.

Modules:
  ring       - consistent hash ring and fixed shard assignment
  httputil   - minimal HTTP client / server helpers (stdlib only)
  store      - per-node shard storage with CAS, idempotency and migration bundles
  node_server- independent storage node container entrypoint
  gateway    - ring coordinator, router, rebalance orchestrator and web console
  loadgen    - concurrent workload / pressure-test endpoint with status API
  verify     - end-to-end scenario verifier
  ctl        - command line client for the gateway admin API
"""

__version__ = "1.0.0"
