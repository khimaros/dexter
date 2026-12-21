# dexter

extract certificates and encrypted private keys from Android APKs using a TOML config, in the browser or on the command line.

![dexter dark OLED WebAssembly APK extractor](docs/media/hero.webp)

status: active | tags: android, cli

Android apps that talk to trusted peers often bundle a CA, a leaf certificate, and an AES-encrypted private key derived by mixing bytes from those certificates. dexter moves DEX scan patterns, ciphers, and byte-mixing expressions into data so supporting a new app is a TOML config instead of another one-off script.

## features

- **config-driven extraction**: define DEX regex scans, `byte[]` literal filters, certificate naming stems, ciphers, and derivation expressions in TOML.
- **browser and CLI parity**: run the same Rust engine locally in WebAssembly with zero uploads, or as a single static binary with zero runtime dependencies.
- **verified APK fetching**: read local files, version-code globs, SHA-256/SHA-512 pinned URLs, or Ed25519 signify-signed repository metadata (`[fetch]`) with APK signer verification.
- **undocumented APK inspection**: list embedded certificates (`--dump certs`) and candidate `byte[]` literals (`--dump arrays`) before writing a config.
- **offline QR and fragment sharing**: export extracted PEM files as downloads or scannable SVG QR codes, and share configs in `#` URL fragments that stay client side.

## quick start

run the static WebAssembly extractor directly in your browser at <https://khimaros.github.io/dexter/>, or install the prebuilt CLI with [reap](https://github.com/khimaros/reap):

```sh
reap install github.com/khimaros/dexter
dexter --version
dexter com.google.android.projection.gearhead
```

prebuilt Linux and macOS tarballs with `SHA256SUMS` are published on [GitHub Releases](https://github.com/khimaros/dexter/releases). extracted files write to `~/.cache/dexter/<config>` (with owner-only permissions on private keys) or to `--out DIR`.

## usage

```sh
# extract from a local APK into a chosen directory
dexter my-app --apk base.apk --out certs/

# fetch and verify an APK URL against a known digest
dexter my-app --apk https://example.org/app/base.apk --sha256 3f2a...

# inspect certificates and candidate byte[] literals in a new APK
dexter some-app --apk base.apk --dump certs
dexter some-app --apk base.apk --dump arrays

# print a client-side share link or write an SVG QR code for a config
dexter my-app.toml --share
dexter my-app.toml --qr share.svg
dexter my-app.toml --qr share.svg --page http://127.0.0.1:8000/
```

configs resolve by bare name from `configs/` next to the binary or `~/.config/dexter/`, or by explicit path. see [docs/config.md](docs/config.md) and [configs/template.toml](configs/template.toml) for writing configs, `[fetch]` signed metadata, and browser CORS/QR details.

## architecture

```text
APK (local / URL / [fetch])  ->  DEX scan (certs + byte[])  ->  byte mixer + cipher  ->  PEM files / SVG QR
```

a single Rust library (`crates/dexter-core`) implements ZIP/DEX scanning, certificate chain verification, compiled byte-mixer expressions, built-in AES-CBC decryption, signify metadata verification, and SVG QR rendering. `crates/dexter-cli` wraps it for the terminal and `crates/dexter-web` compiles the same engine to WebAssembly for `web/`.

limits:

- scans DEX string pools and `fill-array-data` `byte[]` literals; keys stored in native `.so` libraries, Android resources, or built character by character are out of reach.
- key derivation models a fixed-size byte mixer; schemes requiring custom hash chains need a core code change.
- browser URL fetches require CORS headers on the remote host (otherwise download the APK locally and drop it into the page), and external command ciphers (`derive.decrypt` commands) are disabled in WebAssembly.

## development

toolchains are pinned in [mise.toml](mise.toml):

```sh
mise install
make                      # release CLI binary -> target/release/dexter
make web                  # WebAssembly bundle -> web/pkg/
make serve                # local web preview at http://127.0.0.1:8000/
make lint                 # rustfmt, clippy (-D warnings), ruff
make test                 # Rust unit tests
make test-e2e             # Python end-to-end tests (CLI + WASM + workflow)
make precommit            # full pre-commit gate
make media                # regenerate docs/media/hero.webp
make clean-intermediates  # drop debug/deps caches, keep target/release/dexter
```

see [REQUIREMENTS.md](REQUIREMENTS.md), [DESIGN.md](DESIGN.md), [CONTRIBUTING.md](CONTRIBUTING.md), and [docs/config.md](docs/config.md).
