# requirements

DRAFT: transcribed from the product owner's request on 2026-10-04.
awaiting review; edit freely.

## product

R1. extract the certificates an apk carries, and the private keys its code
    keeps encrypted, for any apk: android auto is one configuration, not the
    program.

R2. everything that differs between apks, certificate authorities and keys
    lives in an external config: where in the apk the material is, which
    certificate is the authority, how files are named, which cipher protects a
    key, and how the app derives its key stream.

R3. the key stream derivation is data, not code: different algorithms, and
    different constants and operators within them, are expressed in the config
    alone.

R4. a config for a known app reproduces what the hand written extraction in
    `../behead/tools/extract-certs.py` produces, and is checked against it.

## operations

R5. needs no venv, no third party packages and no service to talk to. amended
    2026-11-24 at the product owner's request to a rust build: one binary and
    one wasm bundle, compiled once. `openssl` went from required to optional,
    since the ciphers an app uses are built in and a config may still name a
    command.

R6. extracting from an apk never writes outside the output directory, and the
    private keys it recovers are written unreadable to others.

## getting an apk

R8. an apk is read from a path, a glob of a cache of them, or a url, both from
    the command line and from the page. a url may be checked against a sha-256
    or sha-512 the config names or `--sha256` gives.

R9. a checksum proves only that a file arrived as described, so an apk may
    instead be named by a repository's signed metadata: a document an ed25519
    (signify) key signs, saying which version of which package is newest, what
    each of its apks hashes to, and which certificate they are signed with.
    the tool verifies the signature, reads the digest and the signer out of the
    document rather than from the apk, and refuses an apk whose digest or
    signing certificate does not match before reading it as an apk.

R10. the same tool runs in a browser over wasm, from static files and no
    server: a config and an apk are read where they are, and the only thing
    that crosses a network is the apk the config or the person named. nothing
    is uploaded anywhere.

## handing the result on

R11. a link may carry a config, the apk url it is for, and that apk's sha-256,
    written after the `#` where a browser keeps it to itself: nothing of it is
    sent to whatever serves the page, repeated in a referer, or left in an
    access log. a qr code of such a link is written beside it, so a phone can be
    pointed at a run without anything being typed. amended 2026-11-25 at the
    product owner's request: the page's share button makes the link and draws
    its qr code from the config the form holds, in place of a code shipped for
    android auto. the apk url and its sha-256 travel inside that config, as
    `[apk] path` and `[apk] sha256`, which is where the page reads them from.

R12. the page draws a qr code of every file a run wrote, for a device that has
    no other way to be given a certificate or a key. the codes are drawn by the
    same wasm the run uses -- no service is told what a key is -- and are of the
    size the rest of this ecosystem reads, so a code of a phone key's pem scans
    the way such a code already does.

## testing

R7. the whole tool is testable end-to-end, with no apk download needed, by
    building a synthetic apk whose mixer is described only by a config.

## status

R1 to R4 and R7 are covered by `tests/e2e/test_extract.py`, which runs the
command on a synthetic apk and, when it is cached, on the android auto apk,
whose files are checked against the digests of what the hand written extraction
wrote. the python tool the rust one was ported from is retired (2026-11-25, at
the product owner's request); the rust tool matched it byte for byte first.

R5 is `make build`, `make web`: the binary needs nothing but itself, and a
config may name a built-in cipher or a command.

R6 is checked per key by mode, in `test_recovers_the_key_under_its_certificates_name`.

R8 is `tests/e2e/test_fetch.py::Urls`, an apk read over a `file://` url with a
digest right, wrong, and given twice over.

R9 is `tests/e2e/test_fetch.py::SignedMetadata`, whose metadata is signed with a
key generated for the test, and which refuses an apk that is not the one named,
one signed by another certificate, a document that is not signed, and a key
that did not sign it.

R10 is `tests/e2e/test_web.py`, which loads the shipped wasm bundle and reads
the same synthetic apk with it.

R11 is `tests/e2e/test_share.py`, which builds a link with the page's own
javascript and with `dexter --share` / `--qr [--page URL]`, reads it back in node, runs the
config it carried through the wasm bundle, checks that the whole thing stays
after the `#` and that an apk url and pinned sha-256 go along whole and are
selected by default, and draws its qr code.

R12 is the library's own `qr` tests, which draw a code, rasterize it and read it
back with a scanner library, and compare what a code holds against what
`qrencode` makes of the same bytes; `test_web.py` asks the shipped bundle for a
code per file it wrote.
