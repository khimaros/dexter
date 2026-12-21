#!/usr/bin/env python3
"""static checks on .github/workflows/release.yml to catch release bugs precommit."""

import os
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
PAGES_WORKFLOW = ROOT / ".github" / "workflows" / "pages.yml"
RELEASE_NOTES = ROOT / ".github" / "release-notes.md"
MISE = ROOT / "mise.toml"
RUST_TOOLCHAIN = ROOT / "rust-toolchain.toml"
BUMP = ROOT / "scripts" / "bump.py"
MAKEFILE = ROOT / "Makefile"
CLI_BUILD_RS = ROOT / "crates" / "dexter-cli" / "build.rs"
SHA_USES = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)")
FULL_SHA = re.compile(r"^[^@]+@[0-9a-f]{40}$")
BAD_TAG_GLOB = re.compile(r"v\[0-9\]\+")


class ReleaseWorkflowTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = WORKFLOW.read_text(encoding="utf-8")

    def test_exists_and_ascii(self):
        self.assertTrue(WORKFLOW.is_file())
        self.assertTrue(self.text.isascii(), "workflow must be ASCII only")

    def test_tag_glob_has_no_regex_plus(self):
        top = self.text.split("\njobs:", 1)[0]
        self.assertIsNone(
            BAD_TAG_GLOB.search(top),
            "github actions tag filters use glob syntax, not regex '+'",
        )
        self.assertIn("v[0-9]*.[0-9]*.[0-9]*", top)

    def test_actions_pinned_to_full_sha(self):
        uses = [m.group(1) for line in self.text.splitlines() if (m := SHA_USES.match(line))]
        self.assertTrue(uses, "expected at least one uses: step")
        for ref in uses:
            self.assertRegex(ref, FULL_SHA, f"action not pinned to 40-char sha: {ref}")

    def test_concurrency_and_least_privilege(self):
        self.assertIn("cancel-in-progress: false", self.text)
        # top-level permissions must be read-only (write belongs only on publish)
        top = self.text.split("\njobs:", 1)[0]
        self.assertIn("contents: read", top)
        self.assertNotIn("contents: write", top)
        publish = self.text.split("\n  publish:", 1)[1]
        self.assertIn("contents: write", publish)
        self.assertIn("actions: read", publish)

    def test_no_workflow_level_secrets(self):
        top = self.text.split("\njobs:", 1)[0]
        self.assertNotIn("secrets.", top, "scope secrets to individual steps, not workflow env")

    def test_posix_target_matrix(self):
        for target in (
            "x86_64-unknown-linux-musl",
            "aarch64-unknown-linux-musl",
            "aarch64-apple-darwin",
            "x86_64-apple-darwin",
        ):
            self.assertIn(target, self.text)
        self.assertNotIn("x86_64-pc-windows-msvc", self.text)
        self.assertNotIn("windows-latest", self.text)
        self.assertNotIn("package zip", self.text)

    def test_uses_gh_release_and_checksums(self):
        self.assertNotIn("softprops/action-gh-release", self.text)
        self.assertIn("gh release create", self.text)
        self.assertIn("--verify-tag", self.text)
        self.assertIn("LC_ALL=C sha256sum", self.text)
        self.assertIn("SHA256SUMS", self.text)

    def test_cargo_build_locked_and_remapped(self):
        self.assertIn("--locked", self.text)
        self.assertIn("--remap-path-prefix=${GITHUB_WORKSPACE}=/src", self.text)
        self.assertIn("--remap-path-prefix=${HOME:-$USERPROFILE}=/build", self.text)

    def test_manifest_version_matches_tag(self):
        self.assertIn("GITHUB_REF_NAME#v", self.text, "check job must verify manifest version == tag")
        self.assertIn("\n  check:\n", self.text)
        self.assertFalse(CLI_BUILD_RS.exists(), "do not override version with build.rs git-describe")

    def test_make_bump_target_and_script(self):
        self.assertTrue(BUMP.is_file(), "expected scripts/bump.py")
        makefile = MAKEFILE.read_text(encoding="utf-8")
        self.assertIn("bump:", makefile)
        with tempfile.TemporaryDirectory() as tmp:
            home = pathlib.Path(tmp)
            cargo = home / "Cargo.toml"
            cargo.write_text('[workspace.package]\nversion = "0.2.5"\n', encoding="utf-8")
            done = subprocess.run(
                ["python3", str(BUMP), "--root", str(home)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn('version = "0.3.0"', cargo.read_text(encoding="utf-8"))
            self.assertIn("git tag v0.3.0", done.stdout)
            done = subprocess.run(
                ["python3", str(BUMP), "--root", str(home), "--level", "patch"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn('version = "0.3.1"', cargo.read_text(encoding="utf-8"))
            done = subprocess.run(
                ["python3", str(BUMP), "--root", str(home), "--version", "1.4.0"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn('version = "1.4.0"', cargo.read_text(encoding="utf-8"))

    def test_bump_patches_local_cargo_lock_with_empty_cargo_home(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = pathlib.Path(tmp) / "repo"
            empty_cargo_home = pathlib.Path(tmp) / "empty_cargo_home"
            empty_cargo_home.mkdir()
            (home / "crates" / "dexter-core").mkdir(parents=True)
            (home / "crates" / "dexter-cli").mkdir(parents=True)
            (home / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/dexter-core", "crates/dexter-cli"]\n\n'
                '[workspace.package]\nversion = "0.2.5"\n',
                encoding="utf-8",
            )
            (home / "crates" / "dexter-core" / "Cargo.toml").write_text(
                '[package]\nname = "dexter-core"\nversion.workspace = true\n',
                encoding="utf-8",
            )
            (home / "crates" / "dexter-cli" / "Cargo.toml").write_text(
                '[package]\nname = "dexter-cli"\nversion.workspace = true\n'
                '[dependencies]\nanstyle-wincon = "0.2.5"\n',
                encoding="utf-8",
            )
            lock = home / "Cargo.lock"
            lock.write_text(
                'version = 4\n\n'
                '[[package]]\nname = "anstyle-wincon"\nversion = "0.2.5"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n\n'
                '[[package]]\nname = "dexter-cli"\nversion = "0.2.5"\n\n'
                '[[package]]\nname = "dexter-core"\nversion = "0.2.5"\n\n'
                '[[package]]\nname = "unrelated"\nversion = "0.2.5"\n',
                encoding="utf-8",
            )
            env = {**os.environ, "CARGO_HOME": str(empty_cargo_home)}
            done = subprocess.run(
                ["python3", str(BUMP), "--root", str(home)],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(done.returncode, 0, done.stderr)
            updated = lock.read_text(encoding="utf-8")
            self.assertIn('name = "dexter-cli"\nversion = "0.3.0"', updated)
            self.assertIn('name = "dexter-core"\nversion = "0.3.0"', updated)
            self.assertIn('name = "anstyle-wincon"\nversion = "0.2.5"', updated)
            self.assertIn('name = "unrelated"\nversion = "0.2.5"', updated)

    def test_release_notes_template_and_wiring(self):
        self.assertTrue(RELEASE_NOTES.is_file(), "expected .github/release-notes.md")
        notes = RELEASE_NOTES.read_text(encoding="utf-8")
        self.assertTrue(notes.isascii(), "release-notes.md must be ASCII only")
        self.assertIn("## install", notes)
        self.assertIn("reap install github.com/khimaros/dexter", notes)
        self.assertIn("SHA256SUMS", notes)
        self.assertIn("## quick start", notes)
        publish = self.text.split("\n  publish:", 1)[1].split("\n  pages:", 1)[0]
        self.assertIn("actions/checkout@", publish)
        self.assertIn('--notes "$(cat .github/release-notes.md)" --generate-notes', publish)

    def test_tag_only_pages_in_release_workflow(self):
        self.assertFalse(
            PAGES_WORKFLOW.exists(),
            "branch-push pages.yml should be folded into tag-only release.yml",
        )
        self.assertIn("actions/upload-pages-artifact@", self.text)
        self.assertIn("\n  pages:\n", self.text)
        pages = self.text.split("\n  pages:\n", 1)[1]
        self.assertIn("needs: publish", pages)
        self.assertIn("pages: write", pages)
        self.assertIn("id-token: write", pages)
        self.assertIn("actions/deploy-pages@", pages)

    def test_mise_toolchains_and_makefile_contract(self):
        self.assertFalse(RUST_TOOLCHAIN.exists(), "manage rust in mise.toml, not rust-toolchain.toml")
        mise = MISE.read_text(encoding="utf-8")
        for tool in ("rust", "python", "ruff", "node", "wasm-pack", "wasm-bindgen"):
            self.assertIn(tool, mise)
        self.assertIn("jdx/mise-action@", self.text)
        makefile = MAKEFILE.read_text(encoding="utf-8")
        for target in (
            "build:",
            "lint:",
            "test:",
            "test-e2e:",
            "precommit:",
            "bump:",
            "release:",
            "clean:",
            "clean-intermediates:",
        ):
            self.assertIn(target, makefile)
        self.assertIn("cargo build --release", makefile)


if __name__ == "__main__":
    unittest.main()
