#!/usr/bin/env python3
"""deterministic dark-mode Playwright capture of the dexter wasm web UI -> docs/media/hero.webp."""

import pathlib
import shutil
import subprocess
import sys
import tempfile
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parents[1]
WEB = ROOT / "web"
FIXTURES = ROOT / "crates" / "dexter-core" / "tests" / "fixtures"
OUT = ROOT / "docs" / "media" / "hero.webp"

sys.path.insert(0, str(ROOT / "tests" / "e2e"))
import fakeapk  # noqa: E402
from test_extract import DECOY, SOURCE, encrypt, stream  # noqa: E402

VIEWPORT = {"width": 1280, "height": 800}
DEMO_CONFIG = """\
[certs]
stem = "O"

[certs.root]
file = "ca.crt"
self_signed = true
subject = "Synthetic Authority"

[derive]
state = 32
vary = "cert_pair"
key_slice = [0, 16]
iv_slice = [16, 32]
decrypt = ["aes-128-cbc"]

[derive.source]
minimum = 32
maximum = 32

[derive.blob]
minimum = 16
multiple = 16

[[derive.steps]]
input = "certs"
update = "add(rotl(v, 3), 17) ^ S(j) ^ D(i)"
"""


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        return


def build_fixture_apk(directory: pathlib.Path) -> pathlib.Path:
    """build a deterministic synthetic apk from committed test fixtures (zero real keys)."""
    root_pem = (FIXTURES / "root.crt").read_text(encoding="utf-8")
    leaf_pem = (FIXTURES / "leaf.crt").read_text(encoding="utf-8")
    leaf_key = (FIXTURES / "leaf.key").read_text(encoding="utf-8")
    ordered = sorted([root_pem, leaf_pem])[::-1]
    blob = encrypt(fakeapk.padded(leaf_key.encode("utf-8")), stream(ordered))
    return fakeapk.apk(
        directory / "synthetic.apk",
        [root_pem, leaf_pem],
        [DECOY, SOURCE, blob],
    )


def serve_web() -> tuple[ThreadingHTTPServer, int]:
    """serve web/ on an ephemeral loopback port in a background thread."""
    handler = partial(QuietHandler, directory=str(WEB))
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


def capture(url: str, apk_path: pathlib.Path, png_path: pathlib.Path) -> None:
    """drive the wasm extractor in dark mode and capture a 1280x800 hero screenshot."""
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport=VIEWPORT, color_scheme="dark", device_scale_factor=1)
        page.goto(url, wait_until="networkidle")
        page.wait_for_selector("#config-badge")
        page.fill("#config-text", DEMO_CONFIG)
        page.wait_for_function(
            "() => document.getElementById('config-badge').textContent.includes('valid config')"
        )
        # frame config, apk, actions, and all three extracted files inside one 1280x800 hero
        page.add_style_tag(
            content=(
                "main { margin: 1.1rem auto; }"
                "header { margin-bottom: 0.9rem; }"
                ".card { margin-bottom: 0.75rem; padding: 1rem 1.25rem; }"
                ".toml-wrap { min-height: 0; height: 10.6rem; }"
                ".dropzone { min-height: 0; padding: 1rem var(--space-4); }"
                "#log { display: none; }"
            )
        )
        page.evaluate(
            "() => {"
            "  const ta = document.getElementById('config-text');"
            "  ta.scrollTop = 0;"
            "  ta.dispatchEvent(new Event('scroll'));"
            "  ta.blur();"
            "}"
        )
        page.set_input_files("#apk", str(apk_path))
        page.wait_for_function(
            "() => !document.getElementById('made').hidden"
            " && document.querySelectorAll('#files .file-row').length === 3"
        )
        page.screenshot(path=str(png_path), full_page=False)
        browser.close()


def main() -> int:
    if not (WEB / "pkg" / "dexter_web_bg.wasm").is_file():
        print("error: web/pkg not built; run make web first", file=sys.stderr)
        return 1
    OUT.parent.mkdir(parents=True, exist_ok=True)
    server, port = serve_web()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            directory = pathlib.Path(tmp)
            apk_path = build_fixture_apk(directory)
            png_path = directory / "hero.png"
            capture(f"http://127.0.0.1:{port}/", apk_path, png_path)
            if shutil.which("cwebp"):
                subprocess.run(
                    ["cwebp", "-quiet", "-q", "85", str(png_path), "-o", str(OUT)],
                    check=True,
                )
                written = OUT
            else:
                written = OUT.with_suffix(".png")
                shutil.copyfile(png_path, written)
    finally:
        server.shutdown()
        server.server_close()
    print(f"wrote {written.relative_to(ROOT)} ({written.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
