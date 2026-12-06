# dexter

extract the certificates an apk carries, and the private keys its code keeps
encrypted, from a description in a config rather than in code.

an android app that talks to something trusted usually carries a certificate
authority, a certificate that authority issued, and the key for it. some of those
apps keep the key aes encrypted inside their own code, keyed by a stream they mix
from the certificates they carry. dexter reads an apk for all of it, and replays
that mixing for the key.

what differs between apps lives in a config: where in the apk the material is,
which certificate is the authority, how files are named, which cipher protects a
key, and how the app mixes the stream that key is keyed from. the mixing is data
too, an expression per step, so a new app is a new config and not a new program.
android auto is `configs/com.google.android.projection.gearhead.toml`.

## use

    cargo build
    ./target/debug/dexter com.google.android.projection.gearhead

or, once installed, `dexter com.google.android.projection.gearhead`.

it writes to `~/.cache/dexter/<config>`, or to `--out DIR`:

    ca.crt          the authority, as the config names it
    carservice.crt  every other certificate, named for its organization
    carservice.key  a private key, named for the certificate holding its public key

a config may be named by its bare name, found under `configs/` next to the tool,
or under `~/.config/dexter`, or given as a path. `--apk` reads an apk other than
the one the config names.

    dexter my-app --apk base.apk --out certs/

nothing is written outside the output directory, and a key is written unreadable
to others.

## where an apk comes from

`--apk` and `[apk] path` both take a path, a glob, or a url, and a glob over a
directory of version codes picks the newest:

    dexter my-app --apk https://example.org/app/base.apk --sha256 3f2a...

`--sha256` is a sha-256 or sha-512 you already have. it says the file arrived as
described; it does not say who described it.

the page reads the same config the same way: a file picked takes the place of
`--apk`, then `[fetch]`, then `[apk] path` when it is a url. a path or a glob is
the disk's, so there the page asks for a file.

a repository that publishes signed metadata says more, and is worth pointing a
config at instead. `[fetch]` names the document, the signify ed25519 key that
signs it, and which package of it to read:

```toml
[fetch]
metadata = "https://apps.grapheneos.org/metadata.1.0.sjson"
key = "RWQtZwEu1br1lMh911L3yPOs97cQb9LOks/ALBbqGl21ul695ocWR/ir"
package = "com.google.android.projection.gearhead"
```

the tool verifies the document's signature, takes the newest version's apk name
and its sha-256 out of the document, downloads it, and checks the digest and the
certificate the apk is signed with against what the document says, before
reading a byte of it as an apk. `[fetch] version` and `[fetch] apk` ask for a
specific version code or a specific split, and `[fetch] url` says where a
repository's packages live; the default is
`"{repo}/packages/{package}/{version}/{apk}"`.

## an apk no config describes yet

`--dump` says what a config could point at:

    dexter some-app --apk base.apk --dump certs
    dexter some-app --apk base.apk --dump arrays

the first lists the certificates it found, with their issuers and how they expire,
and the second the byte[] literals in its code, with the sizes the config's
filters would keep. `configs/template.toml` documents every setting, and is the
shape the tool assumes when a config says nothing -- and what the page starts
from.

## writing a config for a new app

1. point `[apk] path` at it and run `--dump certs`. set `[certs.root]` until
   exactly one certificate matches, and `[certs] stem` until the names please.
2. if a key is in the clear, `[keys] plaintext = true` finds it.
3. if it is not, look for it with `[derive]`: `--dump arrays` for the literals,
   the state size and the mixing in the app's own code, which is a loop over a
   byte array. write those as steps, and check the constants against
   `configs/com.google.android.projection.gearhead.toml`, which is one worked
   out end to end.
4. run it. a wrong constant costs a run and finds nothing, which is the only
   feedback there is: the app does not tell you it failed.

## in the browser

the page is at <https://khimaros.github.io/dexter/>, published from master. to
run it from a checkout:

    make serve

then open <http://localhost:8000>. the page is static files and the same engine
compiled to wasm: a config and an apk are read where they are, and the only
thing that crosses a network is an apk the config or you named. nothing is
uploaded anywhere, and what the run writes comes back as download links.
`make serve HOST=0.0.0.0` lets a phone on the same network reach it.

a browser fetches an apk from another site only if that site allows it with a
CORS header. the grapheneos repository does not, so an apk from there has to be
downloaded first and picked as a file, which takes the place of the config's
`[fetch]` the way `--apk` does on the command line.

each file the run writes is offered twice: as a link to save, and as a qr code
of itself, drawn by the same wasm the run used. that is for a device which has
no other way to be given a certificate -- the `carservice.crt` and `carservice.key`
a headunit wants, say, or the pair `../behead` looks for in
`~/.cache/behead/certs` and serves to a car. a code of a phone key's pem is 145
modules to a side, which is the size such codes already circulate at, and a
phone picks it out of a screen at arm's length. a code of a private key is a copy
of that key, and the page says so above them.

## a link that fills the page in

the page's share button makes a link to itself and draws its qr code: the config
in the box, deflated into the address after the `#`. a browser keeps what is
after the `#` to itself, so nothing of the config is sent to whatever serves the
page, nothing of it is repeated in a referer, and nothing of it lands in an
access log. scanning the code opens the page with the config already in it, and
nothing runs until run is pressed, since a run fetches an apk. an apk picked off
a disk is not in the config, so it cannot go along: name its url as `[apk] path`
instead. a link made on the published page works from any phone; one made from
`make serve` needs `HOST=0.0.0.0` and an address the phone can reach.

a `sha256` under `[apk]` goes along with the rest of the config, so what the page
downloads is checked against it; leave it out and a url is taken as it comes. a
config is a kilobyte of text and a qr code is only so big, so it is deflated
first, which a phone reads off a screen at arm's length.

the command line writes the same link and qr code from any config file, pointing
at <https://khimaros.github.io/dexter/> by default or at `--page URL` (such as a
local `make serve`):

    dexter my-app.toml --share
    dexter my-app.toml --share --page http://127.0.0.1:8000/
    dexter my-app.toml --qr share.svg
    dexter my-app.toml --qr share.svg --page http://127.0.0.1:8000/
    dexter my-app.toml --qr share.svg --apk https://example.org/app.apk --sha256 3f2a...

`--share` prints just the link; `--qr PATH` also writes the svg qr code (`--qr -`
writes the svg to stdout). when the config names an apk url under `[apk] path`
(or `[fetch]`), scanning or opening the link loads the config and uses that url
by default unless a local file is picked.

## needs

a rust toolchain to build, and nothing to run: one binary, no venv, no packages,
no service to talk to. the ciphers an app uses are built in, and a config may
still name a command such as `openssl` as its cipher.

    make build test

`make test-unit` runs the rust tests, `make test-e2e` the python driven ones --
the command on a synthetic apk, the wasm bundle as shipped, and the android auto
apk when it is cached. `make precommit` adds rustfmt, clippy and ruff.

## limits

it reads the code of an apk. a key hidden in a native library, in a resource, or
built one character at a time is out of reach, since a config reaches material
through a regular expression over a dex file and through the header a dex puts in
front of a byte[] literal.

a derivation is a byte mixer over a fixed state, because that is what the apps
here do. an app that keys its blob some other way, with a hash chain for one,
needs a step the expression language cannot say, and that is a change to the
program.
