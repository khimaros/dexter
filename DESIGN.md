# design

## shape

two tools over one library. `crates/dexter-core` holds everything the tool does,
`crates/dexter-cli` is the command, and `crates/dexter-web` is the same engine
compiled to wasm behind a page of static files. neither tool reaches past what
it is handed -- a config, the bytes of an apk, and a callback for the log -- so
the browser runs the identical search with no files and no network of its own.
nothing in core touches a shell except a cipher a config names as a command, and
that path is compiled out for wasm.

dexter is four steps over one apk, each reading the config:

1. `regions` reads the apk entries the config calls code
2. `certificates` and `byte_arrays` find the material in them: pems by a regular
   expression, byte[] literals by the header a dex puts in front of them
3. `authority` splits the certificates into the one the config says is the
   authority and the rest, and `write_certificates` writes them and verifies
   each other certificate's signature against the authority's public key
4. `keys` finds keys in the clear and, if the config describes a derivation,
   replays it over every candidate until a blob opens

`engine::run` is those four and returns the files it would write, so the command
can chmod a key and the page can hand it to a download link. `engine::Apk::read`
reads an apk once and holds its regions, certificates and arrays.

the config is loaded over `Default` and `check`ed before any of that runs, so a
config that cannot be acted on fails at load with the name of the setting at
fault. `configs/template.toml` documents every setting and a test keeps it equal
to the defaults.

## getting an apk

`net::fetch` reads a url through `curl` or `wget`, whichever answers, and a
`file://` url straight off the disk. `checksum` refuses bytes that are not the
digest named, reading the algorithm off the length of what was given.

`metadata` reads what a repository signs over its apks: json with a signify
signature appended after its last brace, base64 of an algorithm, a key name and
an ed25519 signature. the config holds the key, so the document is what gets
checked rather than trusted. out of it come the newest version's apk name, its
sha-256, and the digests of the certificates apks of that package are signed
with. `apk::signers` finds the second of those in the apk itself: the
certificates of its signing block, which sits between its entries and its
central directory -- walked as der and kept where the der reads as a
certificate, deduplicated by digest. a digest says a file arrived as described;
the two together say the repository that signed the metadata is the one whose
certificate signed the apk.

## scan

an apk is a zip and its code is its dex files, whose string pool holds pems with
their line breaks escaped and whose byte[] literals are introduced by a
fill-array-data payload: an ident, an element width of one and a uint32 length.
Both are configurable, since another packing is another header and another
length.

the patterns are unanchored, so a match is found inside other literals too.
those are not filtered by what they are, only by the length bounds a config gives
`[derive.source]` and `[derive.blob]`, and the ones that survive are simply tried
and simply fail to decrypt.

certificates are returned in sorted pem order, which is the order a config's
`vary = "none"` mixes them in. Every other `vary` tries the orders, so a config
for an app whose order is unknown does not have to know it.

## names, and who a key belongs to

a certificate is named for the distinguished name field `[certs] stem` picks, so
that the files that come out of an apk read like the app. a private key is named
for the certificate whose subject public key matches it, which is why
`[keys] require_certificate` exists: a key whose certificate is not in this apk
has no name, and keeping it anyway means a name of its own.

## derivation

`mixer.rs` knows the shape and nothing else. a derivation is a state size, a seed,
and an ordered list of steps; a step has an input to mix over, a number of rounds,
a loop order and an update expression.

each step's expression is *parsed* into a tree by `expr.rs` -- tokens, precedence
climbing, then compiled to a small instruction list -- and evaluated per byte.
the compiled tree costs a match per node, which on 48 state bytes over a few
thousand arrays is not where the time goes, and it means an expression is data
the program interprets rather than code it hands to an `eval`.

the operators are the ones the configs write, with python's semantics, since
the first configs were written for a python tool: `//` and `%` floor,
`bnot`/`bor`/`band` and `rotl`/`rotr` work on two's complement bytes, and every
result is taken mod 256.

an expression sees the state byte `v`, the indexes `i` and `j`, the lengths `n`
and `m`, and two byte streams: `S(k)` for the source array and `D(k)` for the
input. Both wrap their index, which is what an app's `source[j % len(source)]`
means, and an index into the input is what lets a step mix over something other
than the byte under it.

the state is rewritten as it is read, so a step whose input is `state` itself
mixes in what the round before left there. that is how the apps here work, and
the reason the pass takes the state rather than a copy of it.

## cipher

a blob is opened either by a built-in cipher -- `aes-128-cbc`, `aes-192-cbc`,
`aes-256-cbc`, which is what the apps here use and what a page without a shell
has to work with -- or by a command from the config with the state's own bytes
filled in as hex: `{key}`, `{iv}`, and `{state}` for the two joined, for a
cipher the tool does not build in:

    decrypt = ["openssl", "enc", "-aes-256-cbc", "-d", "-K", "{key}", "-iv", "{iv}"]

the search is over whatever the cipher returns, looking for `[scan] private_key`,
so a cipher the tool does not know needs a command and one it does needs none.
The cbc mode is written out by hand over `aes`, which is forty lines and keeps
the dependency tree small enough to compile to wasm.

## search

the cost is `sources x certificate selections x blobs` cipher invocations, which
is why the length bounds exist: android auto is 31 sources, 2 orders of its two
certificates and 3 candidate blobs, and takes a few seconds. `--dump arrays`
prints what a config's filters would keep, before paying for a run.

## trusting a config

an update expression is parsed and evaluated by the program, so a config can no
longer make the tool run something: it can only say what to mix. the command in
`derive.decrypt` is still trusted input, and is the one place a config reaches
outside, so the web build compiles it out and refuses it there.

the page takes the same config text a command line does, which is worth saying
out loud in its UI: pointing it at a config with a command cipher does nothing,
and a config whose `[apk] path` is a url fetches that url from the browser. the
config is the one place the page learns where an apk is, in the order the
command line uses: a file picked stands for `--apk`, then `[fetch]`, then a url
as `[apk] path` (`apk_url` in the web crate). a path or a glob is the disk's,
and the page asks for a file instead.

a browser only hands a page another site's bytes if that site sends a CORS
header allowing it, so a url or a repository's metadata the page is pointed at
works only from a host that does. the grapheneos repository does not, so for an
apk from there the page reads a file picked off the disk.

## where the page lives

github pages, from `.github/workflows/release.yml`: pushing a `vX.Y.Z` tag runs
every test, builds the wasm with the toolchains pinned in `mise.toml`, publishes
the release tarballs and `SHA256SUMS`, and deploys `web/` as it is. the page is
static and every path in it is relative, so it runs the same under `/dexter/`
there as at the root of `make serve`.

## passing it on

a link carries its own config, and with it the apk's url and digest as `[apk]
path` and `[apk] sha256`: json, deflated and written base64url after the `#`,
which a browser neither sends to a server nor leaves in a log. the page's share
button writes one of what the form holds, with `share` in `web/fragment.js`, and
`dexter CONFIG --share` / `--qr OUT.svg [--page URL]` writes the same link and
svg from the command line via `dexter_core::share` (defaulting to
`https://khimaros.github.io/dexter/`). the codec is a module of its own rather
than lines inside `app.js` so that tests can run both of its ends in node, the
way a browser would.

`qr::svg` draws the codes a run offers and the code of a shared link, behind a
`qrcode` feature turned on by the web crate and the cli. it is an svg with one path element, every run of dark modules in
a single `h` command, since a page drawing 20 000 rects is a page that stutters.
the error correction level is the low one, as `qrencode` defaults to, but the two
pack a payload differently -- this into one run of bytes, `qrencode` into several
runs of whatever mode suits each -- so the codes differ and a scanner reads
either, which is what its tests check: one draws, rasterizes and reads back with
a scanner library, the other compares what both hold.

## testing

`tests/e2e/fakeapk.py` builds an apk of our own: an authority and a leaf from the
openssl command, pems escaped the way a string pool escapes them, and byte[]
literals with the header a dex gives them. `test_extract.py` mixes the blob with
its own loop over its own constants, which the config then describes from the
outside, so the fixture and the tool are two readings of what a mixer is. the
android auto tests run the real config against the cached apk and are skipped
when it is not there.

the tool began in python and was ported to rust against it, byte for byte, then
the python tool was retired. what it settled stays as recorded answers: the
android auto digests, and the synthetic app's own pems and key. `test_fetch.py`
covers an apk from a url and from signed metadata; its `SignedMetadata` class
signs a metadata document with a key generated by the
test and puts a signing block into an apk of its own, which is how the signer
check gets tested without a repository to point at. `test_web.py` loads the
wasm bundle a person would get and reads the same synthetic apk through it, and
`test_share.py` writes and reads a shared link with the page's own javascript.
