## install

### linux / macos (reap)

```sh
reap install github.com/khimaros/dexter
```

### manual

download the archive for your platform from the assets below, verify checksums, and extract:

```sh
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf dexter-<version>-<target>.tar.gz
```

or run the static wasm page directly in your browser at <https://khimaros.github.io/dexter/>.

## quick start

```sh
dexter --version
dexter my-app.toml --apk base.apk --dump certs
dexter my-app.toml --apk base.apk --out certs/
dexter my-app.toml --qr share.svg
```
