# configuration and browser reference

deep reference for writing dexter TOML configs, verifying APK downloads,
and sharing configs or extracted files over URL fragments and QR codes.
every setting and default value is also documented inline in
[configs/template.toml](../configs/template.toml).

## APK sources and verification

`--apk` and `[apk] path` accept a local file path, a glob, or an HTTP(S) URL.
when a glob matches a directory of version codes, dexter picks the highest
numeric version code.

```sh
dexter my-app --apk https://example.org/app/base.apk --sha256 3f2a...
```

`--sha256` accepts a SHA-256 or SHA-512 hex digest and verifies the downloaded
bytes before reading the APK.

for repositories publishing signify-signed metadata, point `[fetch]` at the
metadata document, its Ed25519 public key, and the package name:

```toml
[fetch]
metadata = "https://apps.grapheneos.org/metadata.1.0.sjson"
key = "RWQtZwEu1br1lMh911L3yPOs97cQb9LOks/ALBbqGl21ul695ocWR/ir"
package = "com.google.android.projection.gearhead"
```

dexter verifies the metadata signature, reads the newest version's APK filename,
SHA-256 digest, and expected APK signing certificates, downloads the APK, and
verifies both the digest and APK signer certificate before inspecting its code.
`[fetch] version` and `[fetch] apk` select a specific version code or split APK,
and `[fetch] url` overrides the package URL template (default
`"{repo}/packages/{package}/{version}/{apk}"`).

output files are written to `~/.cache/dexter/<config>` or `--out DIR`:

- `ca.crt` -- the authority certificate named by `[certs.root]`
- `<stem>.crt` -- each other certificate, named from `[certs] stem`
- `<stem>.key` -- each recovered private key, matched to its certificate and
  written with owner-only permissions (`0600`)

nothing is written outside the chosen output directory.

## writing a config for a new app

1. point `[apk] path` (or `--apk`) at the APK and run `--dump certs`. adjust
   `[certs.root]` until exactly one certificate matches as the authority and
   set `[certs] stem` for the desired output filenames.
2. if the private key is stored unencrypted in DEX, set `[keys] plaintext = true`.
3. if the private key is encrypted, run `--dump arrays` to inspect `byte[]`
   literals matching `[derive.source]` and `[derive.blob]`, then translate the
   app's key-derivation loop into `[[derive.steps]]` update expressions and set
   `key_slice`, `iv_slice`, and `decrypt`.
4. run dexter against the APK. a wrong constant or slice produces no recovered
   key.

built-in ciphers (`aes-128-cbc`, `aes-192-cbc`, `aes-256-cbc`) require no
external tools and work in both the CLI and WebAssembly builds. on the CLI,
`derive.decrypt` can also run an external command template (for example
`openssl`) with `{key}`, `{iv}`, and `{state}` hex placeholders.

## browser extractor, CORS, and sharing

the static WebAssembly page at <https://khimaros.github.io/dexter/> (or locally
via `make serve`, using `HOST=0.0.0.0` for LAN access) runs the same engine
locally with zero uploads. APK source precedence matches the CLI: a picked local
file overrides `[fetch]`, which overrides an HTTP(S) `[apk] path`.

browsers only allow cross-origin fetches when the remote host sends CORS
headers. when a host blocks CORS (for example, the GrapheneOS app repository),
the page displays a direct download link so you can save the APK locally and
drop it into the picker.

each extracted file is offered as both a file download and an SVG QR code
rendered locally in WebAssembly so certificates or keys can be transferred to
devices without file sharing. private-key QR codes carry a visible warning
badge.

the `share` button (and `dexter CONFIG --share` / `--qr PATH`) compresses the
TOML config into a base64url `#` URL fragment. browsers keep fragments client
side, so the config is never sent to the static host or written to server logs.
opening or scanning the link pre-populates the config and waits for explicit
user action before fetching or extracting.
