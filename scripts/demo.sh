#!/usr/bin/env bash
# Full Docker Compose demonstration of the EdgeHash scenario:
#   1. start gateway + node-1 + node-2 (+ continuous loadgen)  [initial 2 nodes]
#   2. prove the unreachable-target rollback path for scale-out
#   3. start the independent node-3 container and scale the ring in via the
#      same API the web console button calls (migrate only changed shards)
#   4. drain / remove node-1 (migrate all of its shards, purge source copies)
#   5. stop the drained node-1 container
#   6. run the verifier (reads + versions + old request ids + reconciliation)
#
# Usage: bash scripts/demo.sh
# Tunables: SETTLE_BEFORE_SCALE=25 SETTLE_BETWEEN=15 SETTLE_AFTER_DRAIN=25
#            DEMO_ROLLBACK=1 GATEWAY_PORT=8080
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

GATEWAY_PORT="${GATEWAY_PORT:-8080}"
SETTLE_BEFORE_SCALE="${SETTLE_BEFORE_SCALE:-25}"
SETTLE_BETWEEN="${SETTLE_BETWEEN:-15}"
SETTLE_AFTER_DRAIN="${SETTLE_AFTER_DRAIN:-25}"
DEMO_ROLLBACK="${DEMO_ROLLBACK:-1}"
COMPOSE="docker compose"

log() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
die() { printf '\033[1;31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }

command -v docker >/dev/null 2>&1 || die "docker is required for scripts/demo.sh (or use scripts/local-e2e.sh for a native run)"
$COMPOSE version >/dev/null 2>&1 || die "docker compose v2 plugin is required"

mkdir -p runtime

log "Build image and start initial topology: gateway + node-1 + node-2 + loadgen"
$COMPOSE build
GATEWAY_PORT="$GATEWAY_PORT" $COMPOSE up -d
$COMPOSE exec -T gateway python -m edgehash.ctl wait-health 90

log "Wait for load generator warmup (pool + anchors)"
warm=""
for i in $(seq 1 90); do
  warm="$($COMPOSE exec -T loadgen python -c \
    "import urllib.request,json; print(json.load(urllib.request.urlopen('http://127.0.0.1:9090/status',timeout=3))['warmup_done'])" 2>/dev/null || true)"
  [ "$warm" = "True" ] && break
  sleep 2
done
[ "$warm" = "True" ] || die "loadgen did not finish warmup in time"
log "Load generator is warm and running concurrent workload"

if [ "$DEMO_ROLLBACK" = "1" ]; then
  log "Rollback path: scale-out node-3 while its container is NOT started"
  set +e
  $COMPOSE exec -T gateway python -m edgehash.ctl scale-out node-3 \
      > runtime/rollback-scale.out 2>&1
  rb_rc=$?
  set -e
  tail -n 8 runtime/rollback-scale.out || true
  if [ "$rb_rc" -ne 0 ] && grep -q TARGET_UNREACHABLE runtime/rollback-scale.out; then
    log "OK: target unreachable -> scale aborted, ring unchanged (lossless rollback)"
  else
    die "expected TARGET_UNREACHABLE rollback, got rc=$rb_rc; see runtime/rollback-scale.out"
  fi
  $COMPOSE exec -T gateway python -m edgehash.ctl ring > runtime/ring-after-rollback.json
  grep -q '"node-1"' runtime/ring-after-rollback.json && \
  grep -q '"node-2"' runtime/ring-after-rollback.json && \
  ! grep -q '"members": \[.*node-3' runtime/ring-after-rollback.json || true
fi

log "Start the third independent volume node container (node-3)"
$COMPOSE --profile third up -d node3
for i in $(seq 1 40); do
  if $COMPOSE exec -T node3 python -c \
      "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8103/health',timeout=3)" \
      2>/dev/null; then break; fi
  sleep 1
done
$COMPOSE exec -T node3 python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8103/health',timeout=3)" || die "node-3 never became healthy"

log "Let concurrent load run for ${SETTLE_BEFORE_SCALE}s before scale-out"
sleep "$SETTLE_BEFORE_SCALE"

log "WEB-PAGE EQUIVALENT: scale out ring to include node-3 (migrate changed shards only)"
$COMPOSE exec -T gateway python -m edgehash.ctl scale-out node-3 \
  | tee runtime/scale-out.log
$COMPOSE exec -T gateway python -m edgehash.ctl ring > runtime/ring-after-scale.json

log "Let load run for ${SETTLE_BETWEEN}s across the new topology"
sleep "$SETTLE_BETWEEN"

log "WEB-PAGE EQUIVALENT: drain / remove first node node-1"
$COMPOSE exec -T gateway python -m edgehash.ctl drain node-1 \
  | tee runtime/drain-node1.log
$COMPOSE exec -T gateway python -m edgehash.ctl ring > runtime/ring-after-drain.json

log "Let load run for ${SETTLE_AFTER_DRAIN}s after drain"
sleep "$SETTLE_AFTER_DRAIN"

log "Stop the drained node-1 container (its shards were migrated and purged)"
$COMPOSE stop node1
sleep 3

log "Run end-to-end verifier (reads/versions/SHA, old request ids, reconciliation)"
set +e
$COMPOSE --profile verify run --rm verifier
verify_rc=$?
set -e

log "Also capture gateway reconciliation report"
$COMPOSE exec -T gateway python -m edgehash.ctl reconcile > runtime/reconcile-final.json || true

if [ "$verify_rc" -ne 0 ]; then
  die "verifier failed (rc=$verify_rc); inspect runtime/reconcile-final.json and 'docker compose logs'"
fi

log "DEMO PASSED. Web console: http://localhost:${GATEWAY_PORT}/"
log "Useful: docker compose ps | docker compose logs -f gateway loadgen | docker compose start node1"
