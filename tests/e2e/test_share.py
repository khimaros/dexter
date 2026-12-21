#!/usr/bin/env python3
"""a link to the page that carries a config and an apk url, and the qr code of it.

the link is written and read with the page's own javascript, in node, and its
code is drawn by the wasm bundle the page loads. that the whole thing sits after
the `#`, where a browser keeps it to itself and no server sees it, is the point,
and is asserted about the built link."""

import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(pathlib.Path(__file__).parent))

import fakeapk
from test_extract import CONFIG, KEY_BYTES, STATE_BYTES

FRAGMENT = ROOT / "web" / "fragment.js"
BUNDLE = ROOT / "web" / "pkg" / "dexter_web.js"
DEXTER = ROOT / "target" / "release" / "dexter"
DEFAULT_PAGE = "https://khimaros.github.io/dexter/"

# decode a link produced by the cli using the page's own javascript and wasm
READ_LINK = """
import fs from "node:fs";
import { read } from %(fragment)s;
import init, { apk_url } from %(bundle)s;
await init(fs.readFileSync(%(wasm)s));
const [link] = process.argv.slice(2);
const carried = await read(link.slice(link.indexOf("#")));
process.stdout.write(JSON.stringify({ carried, apk_url: apk_url(carried.config) }));
"""

# what the share button does with the form, and what the page does with the link
# it opens at: the payload in, the link, its qr code's side and what was read out
SHARE = """
import fs from "node:fs";
import { read, share } from %(fragment)s;
import init, { extract, qr } from %(bundle)s;
await init(fs.readFileSync(%(wasm)s));
const [address, payload, apk] = process.argv.slice(2);
const link = await share(address, JSON.parse(payload));
const drawn = qr(new TextEncoder().encode(link));
const carried = await read(link.slice(link.indexOf("#")));
const run = apk ? JSON.parse(extract(carried.config, "base.apk", fs.readFileSync(apk), "", null)) : null;
process.stdout.write(JSON.stringify({ link, carried, run,
  side: Number(/viewBox="0 0 (\\d+) \\d+"/.exec(drawn)[1]) - 8 }));
"""


def pinned(text, url, sha256):
    """a config whose apk is a url with its digest, which is what a link to a
    run someone else can repeat carries"""
    return re.sub(r'(?m)^path = ".*"$', f'path = "{url}"\nsha256 = "{sha256}"', text, count=1)


class Shared(unittest.TestCase):
    """a link out of the form and back into it"""

    @classmethod
    def setUpClass(cls):
        if not shutil.which("node"):
            raise unittest.SkipTest("node is not installed to run the page's code with")
        if not BUNDLE.is_file():
            raise unittest.SkipTest(f"{BUNDLE} is not built; run make web")
        cls.home = tempfile.TemporaryDirectory()
        directory = pathlib.Path(cls.home.name)
        cls.root_pem, cls.leaf_pem, _ = fakeapk.authority_and_leaf(directory)
        cls.apk = fakeapk.apk(directory / "app.apk", [cls.root_pem, cls.leaf_pem], [])
        cls.text = CONFIG.format(state=STATE_BYTES, key=KEY_BYTES, rotate=3, add=17,
                                 apk=cls.apk, out=directory / "out", fingerprint="")

    @classmethod
    def tearDownClass(cls):
        cls.home.cleanup()

    def shared(self, address, payload, apk=None):
        script = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory())) / "share.mjs"
        script.write_text(SHARE % {
            "fragment": json.dumps(str(FRAGMENT)),
            "bundle": json.dumps(str(BUNDLE)),
            "wasm": json.dumps(str(BUNDLE.parent / "dexter_web_bg.wasm")),
        })
        done = subprocess.run(["node", str(script), address, json.dumps(payload)]
                              + ([str(apk)] if apk else []), capture_output=True, text=True)
        if done.returncode != 0:
            raise AssertionError(done.stderr or done.stdout)
        return json.loads(done.stdout)

    def test_a_link_carries_what_it_was_given(self):
        """the config is the whole of it: the apk's url and its digest are in the
        config, so what the page downloads is checked against it"""
        payload = {"config": pinned(self.text, "https://example.org/base.apk", "0" * 64)}
        self.assertEqual(self.shared("http://localhost:8000/", payload)["carried"], payload)

    def test_nothing_of_it_is_sent_anywhere(self):
        """the config is after the `#`, so the serving of the page never sees it,
        and a referer or an access log keeps nothing of it either. a link the page
        was opened at is replaced, not appended to"""
        link = self.shared("https://example.github.io/dexter/#d=old",
                           {"config": self.text})["link"]
        page, fragment = link.split("#", 1)
        self.assertEqual(page, "https://example.github.io/dexter/")
        self.assertNotIn("?", page)
        self.assertTrue(fragment.startswith("d="))
        self.assertNotIn("old", fragment)

    def test_the_page_runs_the_config_the_link_carried(self):
        made = self.shared("http://localhost:8000/", {"config": self.text}, self.apk)
        self.assertIn("signed by the authority", made["run"]["log"])
        self.assertEqual(sorted(each["name"] for each in made["run"]["files"]),
                         ["ca.crt", "synthetic-phone.crt"])

    def test_a_link_of_the_most_it_carries_fits_a_qr_code(self):
        """a config the size of the android auto one, its apk url and its digest,
        at an address a phone on the same network would use"""
        payload = {"config": pinned(self.text, "https://example.org/base.apk", "2" * 64)}
        side = self.shared("http://192.0.2.1:8000/", payload)["side"]
        self.assertGreaterEqual(side, 21)
        self.assertLessEqual(side, 177, "a qr code stops at version 40")


class CliShare(unittest.TestCase):
    """generating a shareable qr code from any config file on the command line"""

    @classmethod
    def setUpClass(cls):
        if not DEXTER.is_file():
            raise unittest.SkipTest(f"{DEXTER} is not built; run make")
        if not shutil.which("node"):
            raise unittest.SkipTest("node is not installed to run the page's code with")
        if not BUNDLE.is_file():
            raise unittest.SkipTest(f"{BUNDLE} is not built; run make web")
        cls.home = tempfile.TemporaryDirectory()
        directory = pathlib.Path(cls.home.name)
        cls.root_pem, cls.leaf_pem, _ = fakeapk.authority_and_leaf(directory)
        cls.apk = fakeapk.apk(directory / "app.apk", [cls.root_pem, cls.leaf_pem], [])
        cls.text = CONFIG.format(state=STATE_BYTES, key=KEY_BYTES, rotate=3, add=17,
                                 apk=cls.apk, out=directory / "out", fingerprint="")

    @classmethod
    def tearDownClass(cls):
        cls.home.cleanup()

    def decode(self, link):
        script = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory())) / "read.mjs"
        script.write_text(READ_LINK % {
            "fragment": json.dumps(str(FRAGMENT)),
            "bundle": json.dumps(str(BUNDLE)),
            "wasm": json.dumps(str(BUNDLE.parent / "dexter_web_bg.wasm")),
        })
        done = subprocess.run(["node", str(script), link], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr or done.stdout)
        return json.loads(done.stdout)

    def test_generates_a_qr_svg_and_default_github_pages_link(self):
        home = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        url = "https://example.org/app/base.apk"
        config_text = pinned(self.text, url, "a" * 64)
        config = home / "app.toml"
        config.write_text(config_text)
        out = home / "share.svg"
        done = subprocess.run([DEXTER, str(config), "--qr", str(out)],
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        link = done.stdout.strip()
        self.assertTrue(link.startswith(f"{DEFAULT_PAGE}#d="), link)
        svg = out.read_text()
        self.assertTrue(svg.startswith("<svg "), svg[:80])
        self.assertIn('<path d="M', svg)
        decoded = self.decode(link)
        self.assertEqual(decoded["carried"], {"config": config_text})
        self.assertEqual(decoded["apk_url"], url)

    def test_allows_an_alternative_page_url(self):
        home = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        config = home / "app.toml"
        config.write_text(self.text)
        out = home / "local.svg"
        done = subprocess.run([DEXTER, str(config), "--qr", str(out),
                               "--page", "http://127.0.0.1:8000/"],
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        link = done.stdout.strip()
        self.assertTrue(link.startswith("http://127.0.0.1:8000/#d="), link)
        self.assertEqual(self.decode(link)["carried"], {"config": self.text})

    def test_embeds_apk_url_override_and_refuses_non_http_url(self):
        home = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        config = home / "app.toml"
        config.write_text(self.text)
        out = home / "override.svg"
        url = "https://example.org/override.apk"
        done = subprocess.run([DEXTER, str(config), "--qr", str(out),
                               "--apk", url, "--sha256", "b" * 64],
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        decoded = self.decode(done.stdout.strip())
        self.assertEqual(decoded["apk_url"], url)
        self.assertIn("b" * 64, decoded["carried"]["config"])
        bad = subprocess.run([DEXTER, str(config), "--qr", str(out), "--apk", "/local/base.apk"],
                             capture_output=True, text=True)
        self.assertNotEqual(bad.returncode, 0)

    def test_prints_just_the_share_link_without_writing_a_qr_file(self):
        home = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        url = "https://example.org/app/base.apk"
        config_text = pinned(self.text, url, "c" * 64)
        config = home / "app.toml"
        config.write_text(config_text)
        done = subprocess.run([DEXTER, str(config), "--share"], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        link = done.stdout.strip()
        self.assertTrue(link.startswith(f"{DEFAULT_PAGE}#d="), link)
        decoded = self.decode(link)
        self.assertEqual(decoded["carried"], {"config": config_text})
        self.assertEqual(decoded["apk_url"], url)
        local = subprocess.run([DEXTER, str(config), "--share",
                                "--page", "http://127.0.0.1:8000/"],
                               capture_output=True, text=True)
        self.assertEqual(local.returncode, 0, local.stderr)
        self.assertTrue(local.stdout.strip().startswith("http://127.0.0.1:8000/#d="))


if __name__ == "__main__":
    unittest.main()
