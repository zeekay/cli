SHELL := /bin/bash
.DEFAULT_GOAL := build

SPEC_URL ?= https://api.hanzo.ai/v1/openapi.json
LOCK := .spec-lock
TEST_ARGS =

.PHONY: build test clean lint verify spec spec-check live live-check

build:
	@cargo build --release --bin hanzo --locked

test:
	@sh scripts/test-installer-strict.sh
	@sh scripts/test-generate-check.sh
	@sh scripts/test-release-waivers.sh
	@bash scripts/test-release-publish.sh
	@cargo build --quiet --features maintainer --bin driftgate --bin genproduct --locked
	@HANZO_HERMETIC_TEST=1 HANZO_TELEMETRY=0 XDG_CACHE_HOME="$(CURDIR)/target/test-cache" cargo test --workspace --locked --no-fail-fast $(TEST_ARGS)

clean:
	@cargo clean

lint:
	@cargo clippy --locked --all-targets -- -D warnings

define fetch_spec
ref=$$(sed -n 's/^ref=//p' $(LOCK)); \
want=$$(sed -n 's/^sha256=//p' $(LOCK)); \
[ -n "$$ref" ] && [ -n "$$want" ] || { echo "$(LOCK) must name the API release and digest"; exit 1; }; \
tmp=$$(mktemp); trap 'rm -f "$$tmp"' EXIT; \
curl -fsSL "$(SPEC_URL)" -o "$$tmp"; \
got=$$(sha256sum "$$tmp" | cut -d' ' -f1); \
[ "$$got" = "$$want" ] || { echo "API document changed: refresh the lock and projection together (expected $$want, got $$got)"; exit 1; }; \
export SPEC="$$tmp" SPEC_REF="$$ref" HANZO_SPEC_REPO="hanzo-inc/cloud"
endef

spec:
	@$(fetch_spec); ./scripts/generate.sh
	@$(MAKE) --no-print-directory live

spec-check:
	@$(fetch_spec); ./scripts/generate.sh --check

live:
	@cargo build --quiet --features maintainer --bin driftgate --locked
	@./target/debug/driftgate --refresh

live-check:
	@cargo build --quiet --features maintainer --bin driftgate --locked
	@./target/debug/driftgate --refresh --check

verify:
	@cargo build --quiet --features maintainer --bin hanzo --bin driftgate --locked
	@./target/debug/driftgate
