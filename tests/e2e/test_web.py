#!/usr/bin/env python3
"""the page as it is shipped: the wasm bundle it loads, run from node with the
same bytes it would be handed in a browser.

what runs here is the artifact a person gets, not the rust crate compiled for
the host, so a wasm that builds but does not answer is caught here. the page's
own javascript is not run -- it is a form and a handful of links -- but the
names it asks the bundle for are checked against what the bundle exports."""

import base64
import json
import os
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

BUNDLE = ROOT / "web" / "pkg" / "dexter_web.js"
PAGE = ROOT / "web" / "app.js"

# the page hands the bundle an apk and a config and takes back a log and files,
# which is all a browser would do with them
RUN = """
import fs from "node:fs";
import init, { extract } from %(bundle)s;
await init(fs.readFileSync(%(wasm)s));
const [apk, config, dump] = process.argv.slice(2);
process.stdout.write(extract(fs.readFileSync(config, "utf8"), "app.apk",
                             fs.readFileSync(apk), "", dump || null));
"""


# and the same bundle asked for a qr code of each file it wrote, which is what
# the page does with it: the svg is the page's, so only its size is asked about
# here. that a scanner reads what this tool draws is settled in the library's own
# tests, which decode the code back with a real decoder
CODES = """
import fs from "node:fs";
import init, { extract, qr } from %(bundle)s;
await init(fs.readFileSync(%(wasm)s));
const [apk, config] = process.argv.slice(2);
const made = JSON.parse(extract(fs.readFileSync(config, "utf8"), "app.apk",
                                fs.readFileSync(apk), "", null));
const codes = [];
for (const one of made.files) {
  const bytes = Uint8Array.from(atob(one.bytes), (each) => each.charCodeAt(0));
  const drawn = qr(bytes);
  codes.push({ name: one.name, side: Number(/viewBox="0 0 (\\d+) \\d+"/.exec(drawn)[1]),
               dark: drawn.includes("<path d=\\"M") });
}
process.stdout.write(JSON.stringify(codes));
"""


# where the page reads an apk from, asked of the bundle for each config given
WHERE = """
import fs from "node:fs";
import init, { apk_url } from %(bundle)s;
await init(fs.readFileSync(%(wasm)s));
process.stdout.write(JSON.stringify(process.argv.slice(2).map(apk_url)));
"""


class Bundle(unittest.TestCase):
    """the wasm bundle the page loads"""

    @classmethod
    def setUpClass(cls):
        if not BUNDLE.is_file():
            raise unittest.SkipTest(f"{BUNDLE} is not built; run make web")
        if not shutil.which("node"):
            raise unittest.SkipTest("node is not installed to load the bundle with")
        cls.home = tempfile.TemporaryDirectory()
        directory = pathlib.Path(cls.home.name)
        cls.root_pem, cls.leaf_pem, _ = fakeapk.authority_and_leaf(directory)
        cls.apk = fakeapk.apk(directory / "app.apk", [cls.root_pem, cls.leaf_pem], [])
        cls.config = directory / "app.toml"
        cls.config.write_text(CONFIG.format(state=STATE_BYTES, key=KEY_BYTES, rotate=3, add=17,
                                            apk=cls.apk, out=directory / "out", fingerprint=""))

    @classmethod
    def tearDownClass(cls):
        cls.home.cleanup()

    def ask(self, text=None, apk=None, dump=None):
        """what the bundle answers for a config and an apk, as the page would get it"""
        home = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        script = home / "ask.mjs"
        script.write_text(RUN % {"bundle": json.dumps(str(BUNDLE)),
                                 "wasm": json.dumps(str(BUNDLE.parent / "dexter_web_bg.wasm"))})
        config = home / "ask.toml"
        config.write_text(text if text is not None else self.config.read_text())
        done = subprocess.run(["node", str(script), str(apk or self.apk), str(config)]
                              + ([dump] if dump else []),
                              capture_output=True, text=True)
        if done.returncode != 0:
            raise AssertionError(done.stderr or done.stdout)
        return json.loads(done.stdout)

    def test_it_reads_the_apk_the_way_the_command_line_does(self):
        made = self.ask()
        self.assertIn("signed by the authority", made["log"])
        by_name = {each["name"]: each for each in made["files"]}
        self.assertEqual(sorted(by_name), ["ca.crt", "synthetic-phone.crt"])
        self.assertEqual(base64.standard_b64decode(by_name["ca.crt"]["bytes"]).decode(),
                         self.root_pem)
        self.assertFalse(any(each["secret"] for each in made["files"]), "no key, nothing secret")

    def test_it_refuses_a_config_it_cannot_act_on(self):
        home = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        script = home / "refuse.mjs"
        script.write_text(RUN % {"bundle": json.dumps(str(BUNDLE)),
                                 "wasm": json.dumps(str(BUNDLE.parent / "dexter_web_bg.wasm"))})
        config = home / "bad.toml"
        config.write_text('scan.entry = "["')
        done = subprocess.run(["node", str(script), str(self.apk), str(config)],
                              capture_output=True, text=True)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("regular expression", done.stderr + done.stdout)

    def test_it_describes_an_apk_a_config_has_not_been_written_for(self):
        made = self.ask(dump="certs")
        self.assertIn("Synthetic Root", made["log"], "what the apk carries")
        self.assertEqual(made["files"], [], "a description writes nothing")
        made = self.ask(dump="arrays")
        self.assertIn("byte arrays", made["log"].lower(), made["log"])


    def test_the_apk_a_config_names_by_url_is_the_one_the_page_fetches(self):
        """the config is the one place an apk's url is written, as on the command
        line; a path or a glob is the disk's, which a page cannot read"""
        home = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        script = home / "where.mjs"
        script.write_text(WHERE % {"bundle": json.dumps(str(BUNDLE)),
                                   "wasm": json.dumps(str(BUNDLE.parent / "dexter_web_bg.wasm"))})
        url = "https://example.org/app/base.apk"
        configs = [f'[apk]\npath = "{url}"\n',
                   '[apk]\npath = "file:///tmp/base.apk"\n',
                   '[apk]\npath = "~/apks/*/base.apk"\n', ""]
        done = subprocess.run(["node", str(script), *configs], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout), [url, "", "", ""])

    def test_every_file_comes_with_a_code_of_its_own(self):
        """the page draws a qr code beside each file it wrote. the size is what
        can be asked of a drawing without a camera: a code is 21 modules to a
        side plus four per version, and the svg adds the spec's quiet zone"""
        home = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        script = home / "codes.mjs"
        script.write_text(CODES % {"bundle": json.dumps(str(BUNDLE)),
                                   "wasm": json.dumps(str(BUNDLE.parent / "dexter_web_bg.wasm"))})
        done = subprocess.run(["node", str(script), str(self.apk), str(self.config)],
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        made = json.loads(done.stdout)
        self.assertEqual(len(made), 2, made)
        for one in made:
            self.assertTrue(one["dark"], f"{one['name']} has no dark modules")
            side = one["side"] - 8  # the quiet zone, four modules each side
            self.assertGreaterEqual(side, 21, f"{one['name']}: {side} modules")
            self.assertEqual((side - 21) % 4, 0, f"{one['name']}: {side} is no qr version")


class Page(unittest.TestCase):
    """the javascript of the page, against what the bundle exports"""

    def test_the_names_the_page_asks_for_are_exported(self):
        asked = re.search(r"import\s+init,\s*\{([^}]*)\}", PAGE.read_text()).group(1)
        exports = (BUNDLE.parent / "dexter_web.d.ts").read_text()
        self.assertIn("export default function __wbg_init", exports, "the page awaits an init")
        for name in (each.strip() for each in asked.split(",")):
            self.assertIn(f"export function {name}(", exports, f"the page asks for {name}")

    def test_the_page_is_the_only_thing_a_person_needs(self):
        """the html, the stylesheet, and every module the page's scripts pull in,
        which is everything a browser is pointed at"""
        index = (ROOT / "web" / "index.html").read_text()
        for asset in re.findall(r'(?:href|src)="([^"]+)"', index):
            self.assertTrue((ROOT / "web" / asset).exists(), f"{asset} is not there")
        for script in re.findall(r'src="(app\.js)"', index):
            imports = re.findall(r'from "(\./[^"]+)"', (ROOT / "web" / script).read_text())
            for each in imports:
                self.assertTrue((ROOT / "web" / each).is_file(), f"{each} is not there")
        self.assertTrue(BUNDLE.is_file(), f"{BUNDLE} is not built; run make web")

    def test_toml_highlighter_escapes_html_and_marks_tokens(self):
        if not shutil.which("node"):
            raise unittest.SkipTest("node is not installed")
        sample = '[apk]\npath = "https://example.org/<script>" # note\nnewest = true\nstate = 48\n'
        script = (
            f'import {{ highlightToml }} from {json.dumps(str(ROOT / "web" / "toml.js"))};'
            f'process.stdout.write(highlightToml({json.dumps(sample)}));'
        )
        done = subprocess.run(["node", "--input-type=module", "-e", script],
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        html = done.stdout
        self.assertNotIn("<script>", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn('class="hl-section"', html)
        self.assertIn('class="hl-key"', html)
        self.assertIn('class="hl-string"', html)
        self.assertIn('class="hl-bool"', html)
        self.assertIn('class="hl-number"', html)
        self.assertIn('class="hl-comment"', html)

    def test_brand_tokens_match_oled_mint_palette(self):
        css = (ROOT / "web" / "style.css").read_text(encoding="utf-8")
        self.assertTrue(css.isascii(), "style.css must be ASCII only")
        for token in (
            "--bg: #09090b",
            "--surface: #121215",
            "--border: #232329",
            "--accent: #34d399",
            "--radius: 14px",
            "--radius-sm: 9px",
            "--radius-xs: 5px",
            '[data-scheme="light"]',
        ):
            self.assertIn(token, css)
        self.assertNotIn("@keyframes", css)
        self.assertNotIn("animation:", css)

    def test_hero_media_exists_and_meets_budget(self):
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertIn("media:", makefile)
        hero = ROOT / "docs" / "media" / "hero.webp"
        self.assertTrue(hero.is_file(), f"missing {hero}; run make media")
        data = hero.read_bytes()
        self.assertGreater(len(data), 1024)
        self.assertLessEqual(len(data), 500 * 1024, "hero image must be <= 500 KB")
        self.assertEqual(data[:4], b"RIFF")
        self.assertEqual(data[8:12], b"WEBP")
        self.assertFalse((ROOT / "docs" / "media" / "icon.svg").exists())
        self.assertFalse((ROOT / "docs" / "media" / "icon-mono.svg").exists())

    @unittest.skipIf(os.environ.get("CI"), "skipped in CI/CD")
    def test_readme_matches_visitor_funnel_standards(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertTrue(readme.isascii(), "README.md must be ASCII-only")
        lines = readme.splitlines()
        self.assertGreaterEqual(len(lines), 80, f"README.md too short ({len(lines)} lines)")
        self.assertLessEqual(len(lines), 150, f"README.md too long ({len(lines)} lines)")
        self.assertEqual(lines[0], "# dexter")
        self.assertNotIn("img.shields.io", readme)
        self.assertNotRegex(readme, r"/(?:home|Users)/[A-Za-z0-9._-]+/")

        headings = re.findall(r"^##\s+(.+?)\s*$", readme, flags=re.MULTILINE)
        self.assertEqual(
            headings,
            ["features", "quick start", "usage", "architecture", "development"],
        )

        above_fold = readme.split("\n## ", 1)[0]
        self.assertIn(
            "![dexter dark OLED WebAssembly APK extractor](docs/media/hero.webp)",
            above_fold,
        )
        self.assertIn("status: active | tags: android, cli", above_fold)

        quick_start = readme.split("\n## quick start\n", 1)[1].split("\n## ", 1)[0]
        self.assertIn("https://khimaros.github.io/dexter/", quick_start)
        self.assertIn("reap install github.com/khimaros/dexter", quick_start)

        for raw in re.findall(r"!?\[[^\]]*\]\(([^)]+)\)", readme):
            target = raw.split("#", 1)[0].split("?", 1)[0].strip()
            if not target or target.startswith(("http://", "https://", "mailto:", "data:")):
                continue
            self.assertTrue((ROOT / target).exists(), f"broken relative link: {raw}")
            if shutil.which("git") and (ROOT / ".git").exists():
                ignored = subprocess.run(
                    ["git", "check-ignore", "-q", target],
                    cwd=ROOT,
                    check=False,
                )
                self.assertNotEqual(
                    ignored.returncode,
                    0,
                    f"relative link points to gitignored file: {raw}",
                )


if __name__ == "__main__":
    unittest.main()
