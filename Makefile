PY := python3
E2E_DIR := tests/e2e
WEB := web
# `make serve HOST=0.0.0.0` lets a phone that scans a shared link reach the page
HOST ?= 127.0.0.1
LEVEL ?= minor
VERSION ?=

.PHONY: build test test-unit test-e2e web serve media lint fmt precommit bump release clean-intermediates clean

# the workspace release build (target/release/dexter)
build:
	cargo build --release --workspace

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

# deterministic dark-mode 1280x800 hero capture -> docs/media/hero.webp
media: web
	uv run --with playwright $(PY) scripts/media.py

lint:
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets -- -D warnings
	ruff check .

fmt:
	cargo fmt --all

precommit: fmt lint build test

# file-only version bump (defaults to minor with patch -> 0; no git mutations)
bump:
	$(PY) scripts/bump.py --level "$(LEVEL)" $(if $(VERSION),--version "$(VERSION)")

# forge-portable local release archive and SHA256SUMS into dist/
release: build
	@ver="$$($(PY) -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["workspace"]["package"]["version"])')" && \
	target="$$(rustc -vV | awk '/^host:/ { print $$2 }')" && \
	name="dexter-v$${ver}-$${target}" && \
	rm -rf "dist/$${name}" && \
	mkdir -p "dist/$${name}/configs" && \
	cp target/release/dexter "dist/$${name}/" && \
	cp LICENSE README.md "dist/$${name}/" && \
	cp configs/template.toml "dist/$${name}/configs/" && \
	tar -C dist -czf "dist/$${name}.tar.gz" "$${name}" && \
	rm -rf "dist/$${name}" && \
	(cd dist && LC_ALL=C sha256sum dexter-*.tar.gz > SHA256SUMS)

# remove debug artifacts and heavy build intermediates while keeping target/release/dexter
clean-intermediates:
	rm -rf target/debug \
		target/release/deps target/release/incremental target/release/build target/release/.fingerprint \
		target/*/*/deps target/*/*/incremental target/*/*/build target/*/*/.fingerprint \
		$(E2E_DIR)/__pycache__ tests/__pycache__ scripts/__pycache__ .ruff_cache

clean:
	cargo clean
	rm -rf $(WEB)/pkg $(E2E_DIR)/__pycache__ tests/__pycache__ scripts/__pycache__ .ruff_cache dist
