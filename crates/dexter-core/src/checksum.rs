//! checking an apk against a digest, so a download is the file it claims to be
//!
//! a checksum may come from the config, from the command line, or from signed
//! metadata, which is the only kind worth trusting on its own. the algorithm is
//! read off the length of what was given, since a digest is only ever as long as
//! the hash that made it.

use sha2::{Digest as _, Sha256, Sha512};

use crate::der::Result;
use crate::mixer::from_hex;

/// a digest of the bytes an apk was downloaded as, or None when nothing was asked
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Digest {
    Sha256,
    Sha512,
}

impl Digest {
    /// the digest a hex string names, by how long it is
    pub fn of(hex: &str) -> Result<Digest> {
        Ok(match hex.replace([':', ' '], "").len() {
            64 => Digest::Sha256,
            128 => Digest::Sha512,
            length => {
                return Err(format!(
                    "checksum: {length} hex digits is not a sha-256 (64) or a sha-512 (128)"
                ));
            }
        })
    }

    pub fn digest(self, bytes: &[u8]) -> Vec<u8> {
        match self {
            Digest::Sha256 => Sha256::digest(bytes).to_vec(),
            Digest::Sha512 => Sha512::digest(bytes).to_vec(),
        }
    }

    pub fn text(self, bytes: &[u8]) -> String {
        self.digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
}

/// check bytes against a checksum written as hex, which may be prefixed with the
/// algorithm and spaced out with colons. an empty checksum asks for nothing
pub fn check(bytes: &[u8], expected: &str, source: &str) -> Result<()> {
    let expected = expected.trim();
    if expected.is_empty() {
        return Ok(());
    }
    let (named, hex) = match expected.split_once(':') {
        Some(("sha256", rest)) => (Digest::Sha256, rest),
        Some(("sha512", rest)) => (Digest::Sha512, rest),
        _ => (Digest::of(expected)?, expected),
    };
    let wanted = from_hex(&hex.replace([':', ' '], ""))?;
    if named.digest(bytes) != wanted {
        return Err(format!(
            "{source}: {} mismatch, it is {} and not {hex}",
            algorithm(named),
            named.text(bytes)
        ));
    }
    Ok(())
}

fn algorithm(digest: Digest) -> &'static str {
    match digest {
        Digest::Sha256 => "sha-256",
        Digest::Sha512 => "sha-512",
    }
}

#[cfg(test)]
mod tests {
    use super::{Digest, check};

    const APK: &[u8] = b"apk";
    const SHA256: &str = "dd37c2d7274f7ea982cb83390c36918fee9ce8889073c44b68cdc00bdb8c3e04";

    #[test]
    fn an_algorithm_is_read_off_its_length() {
        assert_eq!(Digest::of(SHA256).unwrap(), Digest::Sha256);
        assert_eq!(Digest::of(&"0".repeat(128)).unwrap(), Digest::Sha512);
        assert!(Digest::of("nope").is_err());
    }

    #[test]
    fn a_file_that_is_not_what_it_was_named_by_is_refused() {
        let named = Digest::Sha256.text(APK);
        assert_eq!(
            named, SHA256,
            "the digest of the apk bytes, as openssl gives it"
        );
        assert!(check(APK, &named, "base.apk").is_ok());
        assert!(check(APK, &named.to_uppercase(), "base.apk").is_ok());
        assert!(check(APK, &format!("sha256:{named}"), "base.apk").is_ok());
        let mismatch = check(APK, &"0".repeat(64), "base.apk").expect_err("a mismatch");
        assert!(mismatch.contains("sha-256 mismatch"), "{mismatch}");
        assert!(mismatch.contains("base.apk"), "{mismatch}");
        assert!(check(&[0, 1], &named, "base.apk").is_err());
        assert!(
            check(APK, "", "base.apk").is_ok(),
            "nothing asked for, nothing refused"
        );
    }

    #[test]
    fn nothing_asked_is_nothing_to_check() {
        assert!(check(APK, "", "base.apk").is_ok());
        assert!(check(APK, "   ", "base.apk").is_ok());
    }
}
