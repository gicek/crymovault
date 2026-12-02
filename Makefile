# CrymoVault build, test and verification entry points.
#
# Naming: <action>[-<crate>]. Without a suffix a target covers the whole workspace; the
# suffixes are `core` (the crymovault library), `cmv` and `cmount`. `test-*` runs cargo tests,
# `verify-*` runs the macOS-only end-to-end scripts, `ci` is the full gate CI runs.

SHELL := /bin/bash
.DEFAULT_GOAL := help

CARGO ?= cargo
TARGET_DIR := $(or $(CARGO_TARGET_DIR),$(CURDIR)/target)
CMV := $(TARGET_DIR)/release/cmv
CLIPPY_FLAGS := --all-targets --all-features -- -D warnings
DOC_FLAGS := --no-deps --all-features
FUZZ ?= preview

.PHONY: help build release release-cmv release-cmount fmt fmt-check \
        lint lint-core lint-cmv lint-cmount doc doc-open \
        test test-core test-cmv test-cmount deny ci ci-linux \
        bench-core bench-cmv golden fuzz verify-edit-formats verify-mount clean

help:
	@echo "CrymoVault — targets are <action>[-<crate>]; crate is core, cmv or cmount"
	@echo ""
	@echo "Build"
	@echo "  make build                 build the workspace (debug)"
	@echo "  make release               build the release binaries cmv and cmount (target/release/)"
	@echo "  make release-cmv           build the release cmv binary"
	@echo "  make release-cmount        build the release cmount binary (macOS)"
	@echo ""
	@echo "Quality"
	@echo "  make fmt                   format the sources"
	@echo "  make fmt-check             check formatting"
	@echo "  make lint                  fmt-check + clippy and rustdoc (warnings denied) for every crate"
	@echo "  make lint-core|cmv|cmount  clippy and rustdoc for one crate"
	@echo "  make doc                   build the API documentation (warnings denied)"
	@echo "  make doc-open              build the API documentation and open it"
	@echo "  make deny                  cargo-deny: advisories, bans, licenses, sources"
	@echo ""
	@echo "Tests"
	@echo "  make test                  cargo tests of every crate (= test-core test-cmv test-cmount)"
	@echo "  make test-core             crymovault unit, integration and doc tests"
	@echo "  make test-cmv              cmv tests"
	@echo "  make test-cmount           cmount tests (macOS)"
	@echo "  make ci                    the full gate: lint, test, deny (what CI runs on macOS)"
	@echo "  make ci-linux              the Linux subset: library and cmv only"
	@echo ""
	@echo "Verification (macOS only, not part of ci)"
	@echo "  make verify-edit-formats   partial edits of real document formats through cmv"
	@echo "  make verify-mount          mount, migrate, protect and unprotect end to end"
	@echo ""
	@echo "Benchmarks and tooling"
	@echo "  make bench-core            library benchmarks (index, discovery, vault, native)"
	@echo "  make bench-cmv             cmv's built-in benchmarks (crypto, kdf, list, seek)"
	@echo "  make golden                write format-vector candidates to target/golden for review"
	@echo "  make fuzz FUZZ=<target>    run one cargo-fuzz target (nightly toolchain and cargo-fuzz)"
	@echo "  make clean                 remove target/"

# ---------------------------------------------------------------- build

build:
	$(CARGO) build --workspace

release: release-cmv release-cmount

release-cmv:
	$(CARGO) build --release -p cmv

release-cmount:
	$(CARGO) build --release -p cmount

# ---------------------------------------------------------------- quality

fmt:
	$(CARGO) fmt --all

fmt-check:
	$(CARGO) fmt --all --check

lint: fmt-check lint-core lint-cmv lint-cmount

lint-core:
	$(CARGO) clippy -p crymovault $(CLIPPY_FLAGS)
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc -p crymovault $(DOC_FLAGS)

lint-cmv:
	$(CARGO) clippy -p cmv $(CLIPPY_FLAGS)
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc -p cmv $(DOC_FLAGS)

lint-cmount:
	$(CARGO) clippy -p cmount $(CLIPPY_FLAGS)
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc -p cmount $(DOC_FLAGS)

doc:
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc --workspace $(DOC_FLAGS)

doc-open:
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc --workspace $(DOC_FLAGS) --open

deny:
	$(CARGO) deny check

# ---------------------------------------------------------------- tests

test: test-core test-cmv test-cmount

test-core:
	$(CARGO) test -p crymovault --all-features

test-cmv:
	$(CARGO) test -p cmv

test-cmount:
	$(CARGO) test -p cmount

ci: lint test deny

ci-linux: fmt-check lint-core lint-cmv test-core test-cmv deny

# ---------------------------------------------------------------- verification (macOS)

verify-edit-formats: release-cmv
	python3 scripts/check-edit-formats.py

verify-mount: release-cmv release-cmount
	python3 scripts/check-mount.py

# ---------------------------------------------------------------- benchmarks and tooling

bench-core:
	$(CARGO) bench -p crymovault

bench-cmv: release-cmv
	$(CMV) bench crypto
	$(CMV) bench kdf
	$(CMV) bench list
	$(CMV) bench seek

# Writes candidates only; the checked-in vectors are never rewritten automatically.
golden:
	$(CARGO) test -p crymovault --lib golden::generate_golden_candidates -- --ignored

fuzz:
	cd fuzz && $(CARGO) +nightly fuzz run $(FUZZ)

clean:
	$(CARGO) clean
