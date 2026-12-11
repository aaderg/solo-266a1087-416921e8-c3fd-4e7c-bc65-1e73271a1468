.PHONY: help test unit smoke local-e2e up up-full build down down-vols demo verify logs ps fdt-samples

GATEWAY_PORT ?= 8080

help:
	@echo "EdgeHash — consistent-hash sharded edge config package platform"
	@echo ""
	@echo "  make test        run stdlib unit tests (ring + store CAS/idempotency/migration)"
	@echo "  make fdt-samples write the FDT compliant/malformed fixture files to samples/fdt/"
	@echo "  make smoke       HTTP semantic smoke against a running stack (GATEWAY_URL env or :8080)"
	@echo "  make local-e2e   full lifecycle scenario with native Python processes (no Docker)"
	@echo "  make build       build the Docker image"
	@echo "  make up          docker compose up -d (gateway + node1 + node2 + loadgen; initial 2 nodes)"
	@echo "  make up-full     also start node-3 and the verifier profile helpers"
	@echo "  make demo        full Docker scenario: rollback probe, scale-out, drain, stop node1, verify"
	@echo "  make verify      run the verifier one-shot container (after the scenario)"
	@echo "  make down        stop containers (keep volumes)"
	@echo "  make down-vols   stop and remove volumes (full reset)"
	@echo "  make logs        follow gateway + loadgen logs"
	@echo "  make ps          compose ps"

test unit:
	python3 -m unittest discover -s tests -v

fdt-samples:
	python3 -m edgehash.fdt.samples samples/fdt

smoke:
	python3 tools/api_smoke.py "$${GATEWAY_URL:-http://127.0.0.1:$(GATEWAY_PORT)}"

local-e2e:
	bash scripts/local-e2e.sh

build:
	docker compose build

up:
	docker compose up -d
	@echo "Web console: http://localhost:$(GATEWAY_PORT)/"

up-node3:
	docker compose --profile third up -d node3

up-full:
	docker compose --profile third --profile verify up -d

demo:
	bash scripts/demo.sh

verify:
	docker compose --profile verify run --rm verifier

down:
	docker compose down

down-vols:
	docker compose down -v

logs:
	docker compose logs -f --tail=100 gateway loadgen node1 node2
