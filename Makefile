PY := python3
E2E_DIR := tests/e2e
WEB := web
# `make serve HOST=0.0.0.0` lets a phone that scans a shared link reach the page
HOST ?= 127.0.0.1

.PHONY: build test test-unit test-e2e web serve lint fmt precommit clean

# the workspace: the library, the command, and the page's wasm
build:
	cargo build --workspace

test: test-unit test-e2e

test-unit:
	cargo test --workspace

test-e2e: build web
	$(PY) -m unittest discover -s $(E2E_DIR) -p 'test_*.py' -v

# the page's wasm, which is what a checkout needs to serve it at all
web:
	wasm-pack build crates/dexter-web --target web --out-dir ../../$(WEB)/pkg --out-name dexter_web

serve: web
	cd $(WEB) && $(PY) -m http.server 8000 -b $(HOST)

lint:
	cargo clippy --workspace --all-targets -- -D warnings
	ruff check .

fmt:
	cargo fmt --all

precommit: fmt lint test

clean:
	cargo clean
	rm -rf $(WEB)/pkg $(E2E_DIR)/__pycache__
