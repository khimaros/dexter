# contributing

## toolchain

`mise install` provides every pinned toolchain from `mise.toml` (rust with the
`wasm32-unknown-unknown` target, `wasm-pack`, `wasm-bindgen`, python, ruff, and
node), which local builds and CI both use. the tests also need the `openssl`
command.

## commands

- `make build` (`make`): release build of the workspace (`target/release/dexter`)
- `make test-unit`: the rust tests
- `make test-e2e`: the python driven tests, after building the binary and the
  page's wasm
- `make web`: the page's wasm bundle, into `web/pkg`
- `make serve`: build it and serve `web/` on :8000
- `make media`: capture deterministic dark-mode `docs/media/hero.webp` via
  Playwright against a synthetic fixture apk
- `make lint`: rustfmt check, clippy with warnings as errors, and ruff
- `make fmt`: rustfmt
- `make precommit`: fmt, lint, build, and every test. run before handing work over.
- `make bump`: bump `Cargo.toml` and `Cargo.lock` (`LEVEL=minor` default, or
  `LEVEL=patch|major`, `VERSION=X.Y.Z`); file-only, no git mutations.
- `make release`: forge-portable local release tarball and `SHA256SUMS` into `dist/`
- `make clean-intermediates`: remove `target/debug` and heavy build intermediates
  while keeping `target/release/dexter`.
- `make clean`: remove all build outputs, `web/pkg`, `dist/`, and caches.

## layout

- `crates/dexter-core`: the library. config, apk and der reading, scan, the
  expression language, ciphers, key recovery, checksums and signed metadata.
  everything the tool does is here, and it reaches for nothing outside what it
  is handed.
- `crates/dexter-cli`: the command. arguments, where a config and an apk come
  from, writing files and their permissions.
- `crates/dexter-web`: the wasm boundary. json in, json out, base64 for files.
- `web/`: the page. static files and the bundle `make web` puts in `web/pkg`.
- `configs/`: one config per apk, named for its package name, plus
  `template.toml`, which documents every setting and is kept equal to the
  defaults by a test.
- `tests/e2e`: python tests of the command and the page. `fakeapk.py` builds a
  synthetic apk; the mixer in `test_extract.py` is written out rather than
  imported, so a config is checked against a second reading of what a mixer is.
- `.github/workflows/release.yml`: on a `vX.Y.Z` tag, validates manifest == tag,
  runs `make lint test`, builds release binaries (linux musl x86_64/aarch64,
  macos aarch64/x86_64) + `SHA256SUMS` with `.github/release-notes.md`, and
  deploys `web/` to github pages.

## the reference

what the android auto config has to write is recorded in `test_extract.py` as
sha-256 digests of the files the hand written extraction wrote, and the
synthetic app's files are checked against the pems and key it was built from. a
python tool once did what the rust one does; it was retired once the rust tool
matched it byte for byte, and these recorded answers are what is left of it.

## adding an algorithm

do not. a step and an update expression are the extension point, and
`configs/template.toml` says what they can say. if an app truly needs a shape
they cannot reach, add it to `expr.rs`/`mixer.rs` in `dexter-core` as another input kind or
operator, with a config for the app that needs it as its test, so the next app
is still a config.

## testing

behaviour that can be seen from outside the tool is tested end to end, by
running it as a command against an apk and reading what it wrote. an apk is a
download, so the test that uses the real one skips rather than fetches, and the
synthetic apk of `fakeapk.py` carries the rest.

a config is data the tool acts on, so every rejection is a test: a bad
expression, a bad regular expression, a slice past the state, a missing cipher,
metadata signed by the wrong key, an apk signed by the wrong certificate.

a unit test is for something with no outside: a der walk, an operator, a
precedence. anything with a command line gets a command line test.

## style

comments and docs are lowercase, and say why. an expression, a config or a
constant that belongs to one app has its home in that app's config.

rust: rustfmt and clippy clean, no `unwrap` on a value that came from an apk or
a config -- a malformed apk is a person's file, not a bug -- and no `std::process`
outside the command cipher and `net::fetch`, both of which are compiled out for
wasm. dependencies stay few: the crypto is `aes`, `rsa`, `p256`/`p384`, `ed25519`
and `sha2`, cbc mode is written out rather than pulled in, and the one encoder is
`qrcode`, behind a feature the web crate and cli turn on. tests get an exception on
both counts: `image` and `rqrr` come in as dev-dependencies so a qr code drawn
here can be read back by a real decoder, and a test may shell out to `qrencode`
where the platform has it, to compare what the two hold.

python (the tests): standard library only, plus ruff.

## references

- `../behead` is what consumes what comes out of here, and `make rpi-image`
  there reads the certificate cache this tool's android auto config writes to.
- the android auto extraction began as `tools/extract-certs.py` in that tree, a
  hard coded version of one config. its output for the cached apk is recorded in
  `tests/e2e/test_extract.py` as sha-256 digests, which is what a config has to
  keep reproducing.
- a repository's signed metadata is the format grapheneos publishes: json plus a
  signify signature, described in `crates/dexter-core/src/metadata.rs`.
