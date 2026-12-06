#!/usr/bin/env python3
"""end to end tests for an apk the dexter command fetches: from a url checked
against a digest, and from a repository's signed metadata. each refusal is
checked by name, since a refusal that says nothing is one nobody can act on."""

import base64
import hashlib
import json
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parent))

import fakeapk
from test_extract import (
    CONFIG,
    DECOY,
    KEY_BYTES,
    SOURCE,
    STATE_BYTES,
    Built,
    encrypt,
    stream,
)
from test_extract import run as dexter


class Urls(Built):
    """an apk read from a url, which is what a config with a checksum or signed
    metadata is for"""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.home = tempfile.TemporaryDirectory()
        directory = pathlib.Path(cls.home.name)
        cls.root_pem, cls.leaf_pem, _ = fakeapk.authority_and_leaf(directory)
        cls.apk = fakeapk.apk(directory / "app.apk", [cls.root_pem, cls.leaf_pem], [])
        cls.digest = hashlib.sha256(cls.apk.read_bytes()).hexdigest()
        cls.url = cls.apk.as_uri()

    @classmethod
    def tearDownClass(cls):
        cls.home.cleanup()

    def config(self, sha256="", **over):
        fields = {"state": STATE_BYTES, "key": KEY_BYTES, "rotate": 3, "add": 17,
                  "apk": "", "out": "unused", "fingerprint": ""}
        fields.update(over)
        text = CONFIG.format(**fields)
        return text.replace("[apk]\npath = \"\"", f"[apk]\npath = \"{self.url}\"\nsha256 = \"{sha256}\"")

    def run_into(self, text, *args):
        home = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        config = home / "url.toml"
        config.write_text(text)
        return dexter(str(config), "--out", home / "out", *args), home / "out"

    def test_a_url_is_read_like_a_file(self):
        done, out = self.run_into(self.config(self.digest))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual((out / "ca.crt").read_text(), self.root_pem)

    def test_an_apk_that_is_not_the_digest_named_is_refused(self):
        done, out = self.run_into(self.config("0" * 64))
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("mismatch", done.stderr)
        self.assertFalse(out.exists(), "a refused apk writes nothing")

    def test_the_digest_the_command_line_names_is_the_one_used(self):
        """--sha256 answers for the config, so a digest given twice over is the
        command line's, and a wrong one there stops the run all the same"""
        done, out = self.run_into(self.config("0" * 64), "--sha256", self.digest)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue((out / "ca.crt").is_file())
        done, _ = self.run_into(self.config(), "--sha256", "0" * 64)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("mismatch", done.stderr)

    def test_a_url_that_leads_nowhere_is_said_so(self):
        text = self.config().replace(self.url, pathlib.Path("/none/nope.apk").as_uri())
        done, _ = self.run_into(text)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("nope.apk", done.stderr)


class SignedMetadata(Built):
    """a repository's signed metadata, in the shape the ones that carry apks
    publish: json, a signify signature over it, and the apks beside it"""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.home = tempfile.TemporaryDirectory()
        directory = pathlib.Path(cls.home.name)
        cls.root_pem, cls.leaf_pem, cls.leaf_key = fakeapk.authority_and_leaf(directory)
        ordered = sorted([cls.root_pem, cls.leaf_pem])[::-1]
        blob = encrypt(fakeapk.padded(cls.leaf_key.encode()), stream(ordered))
        # the apk, where a repository's packages directory would keep it
        cls.packages = directory / "packages" / "com.example.app" / "179663454"
        cls.packages.mkdir(parents=True)
        cls.apk = fakeapk.apk(cls.packages / "base.apk", [cls.root_pem, cls.leaf_pem],
                              [DECOY, SOURCE, blob])
        # the apk is signed the modern way, so a repository can name the
        # certificate it was signed with and the tool can check that name
        sign_with(cls.apk, [der(cls.leaf_pem)])
        cls.leaf_digest = hashlib.sha256(der(cls.leaf_pem)).hexdigest()
        cls.metadata = directory / "metadata.1.0.sjson"
        # a signing key, in the signify shape: an algorithm, a key name, a key
        run(directory, "genpkey", "-algorithm", "ed25519", "-out", "repo.key")
        run(directory, "pkey", "-in", "repo.key", "-pubout", "-outform", "der", "-out", "repo.pub")
        cls.key = signify_key((directory / "repo.pub").read_bytes())
        sign(directory, document(cls.apk, [cls.leaf_digest]), cls.metadata)
        # an apk of the same app signed by somebody else, which a repository that
        # names one signer has to refuse however right its digest is
        cls.wrong = directory / "wrong-signer.sjson"
        elsewhere = directory / "packages" / "com.example.app" / "100000000"
        elsewhere.mkdir()
        cls.other = fakeapk.apk(elsewhere / "base.apk", [cls.root_pem, cls.leaf_pem],
                                [DECOY, SOURCE, blob])
        sign_with(cls.other, [intruder(directory)])
        sign(directory, document(cls.other, [cls.leaf_digest], "100000000"), cls.wrong)

    @classmethod
    def tearDownClass(cls):
        cls.home.cleanup()

    def config(self, key=None, metadata=None):
        fields = {"state": STATE_BYTES, "key": KEY_BYTES, "rotate": 3, "add": 17,
                  "apk": "", "out": "unused", "fingerprint": ""}
        return (f"[fetch]\nmetadata = \"{(metadata or self.metadata).as_uri()}\"\n"
                f"key = \"{key if key is not None else self.key}\"\n"
                "package = \"com.example.app\"\n" + CONFIG.format(**fields))

    def run_into(self, text):
        home = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        config = home / "fetch.toml"
        config.write_text(text)
        return dexter(str(config), "--out", home / "out"), home / "out"

    def name_the_apk(self, apk=None, signers=None):
        """a document naming the apk as it is now, so a test that changed one
        does not leave the others reading a stale digest"""
        signers = [self.leaf_digest] if signers is None else signers
        sign(pathlib.Path(self.home.name), document(apk or self.apk, signers), self.metadata)

    def test_the_apk_the_metadata_names_is_the_apk_read(self):
        self.name_the_apk()
        done, out = self.run_into(self.config())
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("Synthetic 1.0", done.stdout, "the metadata's own label for it")
        self.assertEqual((out / "ca.crt").read_text(), self.root_pem)
        self.assertEqual((out / "synthetic-phone.key").read_text(), self.leaf_key)

    def test_the_newest_version_is_the_one_taken(self):
        newest = self.packages.parent / "199999999"
        newest.mkdir()
        shutil.copyfile(self.apk, newest / "base.apk")
        sign(pathlib.Path(self.home.name), newer(self.apk, [self.leaf_digest]).encode(), self.metadata)
        done, _ = self.run_into(self.config())
        self.assertIn("199999999", done.stdout, f"{done.stdout}{done.stderr}")

    def test_a_document_that_is_not_signed_is_refused(self):
        unsigned = pathlib.Path(self.home.name) / "unsigned.sjson"
        unsigned.write_bytes(document(self.apk))
        done, _ = self.run_into(self.config(metadata=unsigned))
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("not signed", done.stderr)

    def test_an_apk_signed_by_another_certificate_is_refused(self):
        """the digest of the apk is right and its signer is not, which is the
        check a digest alone cannot make"""
        done, _ = self.run_into(self.config(metadata=self.wrong))
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("not a signer", done.stderr)

    def test_an_apk_that_is_not_the_one_named_is_refused(self):
        self.name_the_apk()
        other = self.packages / "base.apk"
        before = other.read_bytes()
        try:
            other.write_bytes(before + b"one more byte of code")
            done, _ = self.run_into(self.config())
            self.assertNotEqual(done.returncode, 0)
            self.assertIn("mismatch", done.stderr)
        finally:
            other.write_bytes(before)

    def test_a_key_that_did_not_sign_it_is_refused(self):
        self.name_the_apk()
        directory = pathlib.Path(self.home.name)
        run(directory, "genpkey", "-algorithm", "ed25519", "-out", "other.key")
        run(directory, "pkey", "-in", "other.key", "-pubout", "-outform", "der", "-out", "other.pub")
        done, _ = self.run_into(self.config(key=signify_key((directory / "other.pub").read_bytes())))
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("not signed", done.stderr)


def run(directory, *args):
    done = subprocess.run(["openssl", *args], cwd=directory, capture_output=True, text=True)
    if done.returncode != 0:
        raise RuntimeError(f"openssl {' '.join(args)} failed: {done.stderr}")


def der(pem):
    """a pem certificate as the der an apk signing block holds"""
    done = subprocess.run(["openssl", "x509", "-inform", "pem", "-outform", "der"],
                          input=pem.encode(), capture_output=True)
    if done.returncode != 0:
        raise RuntimeError(done.stderr.decode())
    return done.stdout


def intruder(directory):
    """a certificate nobody asked for, as der, to sign an apk with"""
    run(directory, "genpkey", "-algorithm", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-out", "intruder.key")
    run(directory, "req", "-x509", "-key", "intruder.key", "-days", "1",
        "-subj", "/CN=Somebody Else", "-outform", "der", "-out", "intruder.der")
    return (directory / "intruder.der").read_bytes()


def sign_with(path, certs):
    """sign an apk the modern way, by putting a signing block between its entries
    and its central directory, which is the only place one can go. the central
    directory moves, which the end of it is what says where it is"""
    raw = path.read_bytes()
    where = struct.unpack_from("<I", raw, raw.rindex(b"PK\x05\x06") + 16)[0]
    inside = sequence(b"".join(certs))
    pairs = struct.pack("<QI", len(inside) + 4, 0x7109871a) + inside
    size = struct.pack("<Q", len(pairs) + 24)
    block = size + pairs + size + b"APK Sig Block 42"
    made = bytearray(raw[:where] + block + raw[where:])
    struct.pack_into("<I", made, len(made) - 6, where + len(block))
    path.write_bytes(made)
    return path


def sequence(value):
    length = len(value)
    head = bytes([0x30, length]) if length < 0x80 else bytes([0x30, 0x82]) + struct.pack(">H", length)
    return head + value


def sign(directory, body, metadata):
    """the json, then the signature over it, appended after its last brace, which
    is how a signify signed document is published"""
    (directory / "body").write_bytes(body)
    run(directory, "pkeyutl", "-sign", "-rawin", "-in", "body", "-inkey", "repo.key",
        "-out", "signature")
    signature = b"Ed" + b"key-name" + (directory / "signature").read_bytes()
    metadata.write_bytes(body + b"\n" + base64.standard_b64encode(signature))


def signify_key(public):
    """a signify key: 'Ed', a name for it, and the raw ed25519 public key, which
    is what the last 32 bytes of a der subject public key info are"""
    return base64.standard_b64encode(b"Ed" + b"key-name" + public[-32:]).decode()


def document(apk, signers=(), version="179663454"):
    """the metadata of one package with one version, naming one apk, its digest
    and the certificates its apks are signed with, as a repository writes it"""
    made = {
        "time": "2026-10-04",
        "packages": {
            "com.example.app": {
                "signatures": list(signers),
                "variants": {
                    version: {
                        "versionCode": int(version),
                        "versionName": "1.0",
                        "label": "Synthetic",
                        "apks": ["base.apk"],
                        "apkHashes": [hashlib.sha256(apk.read_bytes()).hexdigest()],
                    }
                },
            }
        },
    }
    return json.dumps(made).encode()


def newer(apk, signers=()):
    """the same metadata with a newer version of the package beside the old one"""
    made = json.loads(document(apk, signers).decode())
    made["packages"]["com.example.app"]["variants"]["199999999"] = {
        "versionCode": 199999999,
        "versionName": "2.0",
        "label": "Synthetic",
        "apks": ["base.apk"],
        "apkHashes": [hashlib.sha256(apk.read_bytes()).hexdigest()],
    }
    return json.dumps(made)


if __name__ == "__main__":
    unittest.main()
