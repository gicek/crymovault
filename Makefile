# CrymoVault build, test and verification entry points.
#
# Naming: <action>[-<crate>]. Without a suffix a target covers the whole workspace; the
# suffixes are `core` (the crymovault library), `crymopack`, `cmvlt` and `crymomount`. `test-*` runs cargo tests,
# `verify-*` runs the macOS-only end-to-end scripts, `ci` is the full gate CI runs.

SHELL := /bin/bash
.DEFAULT_GOAL := help

CARGO ?= cargo
TARGET_DIR := $(or $(CARGO_TARGET_DIR),$(CURDIR)/target)
CMVLT := $(TARGET_DIR)/release/cmvlt
CLIPPY_FLAGS := --all-targets --all-features -- -D warnings
DOC_FLAGS := --no-deps --all-features
FUZZ ?= preview

.PHONY: help build release release-cmvlt release-crymomount fmt fmt-check \
        lint lint-core lint-crymopack lint-cmvlt lint-crymomount doc doc-open \
        test test-core test-crymopack test-cmvlt test-crymomount deny ci ci-linux \
        bench-core bench-cmvlt golden fuzz verify-edit-formats verify-mount verify-mount-faults clean

help:
	@echo "CrymoVault — targets are <action>[-<crate>]; crate is core, crymopack, cmvlt or crymomount"
	@echo ""
	@echo "Build"
	@echo "  make build                 build the workspace (debug)"
	@echo "  make release               build the release binaries cmvlt and crymomount (target/release/)"
	@echo "  make release-cmvlt         build the release cmvlt binary"
	@echo "  make release-crymomount    build the release crymomount binary (macOS)"
	@echo ""
	@echo "Quality"
	@echo "  make fmt                   format the sources"
	@echo "  make fmt-check             check formatting"
	@echo "  make lint                  fmt-check + clippy and rustdoc (warnings denied) for every crate"
	@echo "  make lint-<crate>          clippy and rustdoc for one crate (core, crymopack, cmvlt, crymomount)"
	@echo "  make doc                   build the API documentation (warnings denied)"
	@echo "  make doc-open              build the API documentation and open it"
	@echo "  make deny                  cargo-deny: advisories, bans, licenses, sources"
	@echo ""
	@echo "Tests"
	@echo "  make test                  cargo tests of every crate (= test-core test-crymopack test-cmvlt test-crymomount)"
	@echo "  make test-core             crymovault unit, integration and doc tests"
	@echo "  make test-crymopack        package format and random-access tests"
	@echo "  make test-cmvlt            cmvlt tests"
	@echo "  make test-crymomount       crymomount tests (macOS)"
	@echo "  make ci                    the full gate: lint, test, deny (what CI runs on macOS)"
	@echo "  make ci-linux              the Linux subset: libraries and cmvlt"
	@echo ""
	@echo "Verification (macOS only, not part of ci)"
	@echo "  make verify-edit-formats   partial edits of real document formats through cmvlt"
	@echo "  make verify-mount-faults   APFS disk-full and live image recovery checks"
	@echo "  make verify-mount          mount, migrate, protect and unprotect end to end"
	@echo ""
	@echo "Benchmarks and tooling"
	@echo "  make bench-core            library benchmarks (index, discovery, vault, native)"
	@echo "  make bench-cmvlt           cmvlt's built-in benchmarks (crypto, kdf, list, seek)"
	@echo "  make golden                write format-vector candidates to target/golden for review"
	@echo "  make fuzz FUZZ=<target>    run one cargo-fuzz target (nightly toolchain and cargo-fuzz)"
	@echo "  make clean                 remove target/"

# ---------------------------------------------------------------- build

build:
	$(CARGO) build --workspace

release: release-cmvlt release-crymomount

release-cmvlt:
	$(CARGO) build --release -p cmvlt

release-crymomount:
	$(CARGO) build --release -p crymomount

# ---------------------------------------------------------------- quality

fmt:
	$(CARGO) fmt --all

fmt-check:
	$(CARGO) fmt --all --check

lint: fmt-check lint-core lint-crymopack lint-cmvlt lint-crymomount

lint-core:
	$(CARGO) clippy -p crymovault $(CLIPPY_FLAGS)
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc -p crymovault $(DOC_FLAGS)

lint-crymopack:
	$(CARGO) clippy -p crymopack $(CLIPPY_FLAGS)
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc -p crymopack $(DOC_FLAGS)

lint-cmvlt:
	$(CARGO) clippy -p cmvlt $(CLIPPY_FLAGS)
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc -p cmvlt $(DOC_FLAGS)

lint-crymomount:
	$(CARGO) clippy -p crymomount $(CLIPPY_FLAGS)
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc -p crymomount $(DOC_FLAGS)

doc:
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc --workspace $(DOC_FLAGS)

doc-open:
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc --workspace $(DOC_FLAGS) --open

deny:
	$(CARGO) deny check

# ---------------------------------------------------------------- tests

test: test-core test-crymopack test-cmvlt test-crymomount

test-core:
	$(CARGO) test -p crymovault --all-features

test-crymopack:
	$(CARGO) test -p crymopack

test-cmvlt:
	$(CARGO) test -p cmvlt

test-crymomount:
	$(CARGO) test -p crymomount

ci: lint test deny

ci-linux: fmt-check lint-core lint-crymopack lint-cmvlt test-core test-crymopack test-cmvlt deny

# ---------------------------------------------------------------- verification (macOS)

verify-edit-formats: release-cmvlt
	python3 scripts/check-edit-formats.py

verify-mount-faults: release-cmvlt release-crymomount
	python3 scripts/check-mount-faults.py

verify-mount: release-cmvlt release-crymomount
	python3 scripts/check-mount.py

# ---------------------------------------------------------------- benchmarks and tooling

bench-core:
	$(CARGO) bench -p crymovault

bench-cmvlt: release-cmvlt
	$(CMVLT) bench crypto
	$(CMVLT) bench kdf
	$(CMVLT) bench list
	$(CMVLT) bench seek

# Writes candidates only; the checked-in vectors are never rewritten automatically.
golden:
	$(CARGO) test -p crymopack --test package generate_package_candidate -- --ignored
	$(CARGO) test -p crymovault --lib golden::generate_golden_candidates -- --ignored

fuzz:
	cd fuzz && $(CARGO) +nightly fuzz run $(FUZZ)

clean:
	$(CARGO) clean
