//! reading the signed metadata a repository publishes over the apks it carries,
//! which is what says an apk pulled from a url is the apk the repository built
//!
//! the document is json with a signify signature over it, appended after its
//! last brace: base64 of a two byte algorithm, an eight byte key name, and an
//! ed25519 signature. a repository's key is base64 of the same header and a
//! thirty two byte public key, so a config need hold the key and nothing else
//! is taken on trust. the document names each apk's digest and the digests of
//! the certificate the apks are signed with, and both are checked before an apk
//! is read at all

use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value;

use crate::apk;
use crate::checksum;
use crate::config::Fetch;
use crate::der::Result;

/// what every signify key and signature is prefixed with: an algorithm and a
/// name for the key, so a document says which of a key set signed it
const HEADER: usize = 10;
const ALGORITHM: &[u8] = b"Ed";

/// what metadata says about the apk to download
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Wanted {
    /// where the apk is downloaded from
    pub url: String,
    /// what the downloaded bytes have to hash to
    pub sha256: String,
    /// what the repository calls it, for a log line
    pub label: String,
    /// the digests of the certificates apks of this package are signed with
    pub signatures: Vec<String>,
}

/// what a document says to download, refusing one the config's key does not sign
pub fn wanted(document: &[u8], fetch: &Fetch) -> Result<Wanted> {
    let (body, signature) = split(document)?;
    verify(body, &signature, &fetch.key, &fetch.metadata)?;
    let made: Value =
        serde_json::from_slice(body).map_err(|why| format!("{why}, reading the metadata"))?;
    let packages = made
        .get("packages")
        .and_then(Value::as_object)
        .ok_or("metadata names no packages")?;
    let package = packages
        .get(&fetch.package)
        .ok_or_else(|| format!("metadata has no {}", fetch.package))?;
    let variants = package
        .get("variants")
        .and_then(Value::as_object)
        .ok_or_else(|| format!("metadata has no versions of {}", fetch.package))?;
    let version = pick_version(variants, &fetch.version)?;
    let variant = &variants[&version];
    let names = strings(variant, "apks")?;
    let hashes = strings(variant, "apkHashes")?;
    let which = match fetch.apk.as_str() {
        "" => 0,
        given => names
            .iter()
            .position(|name| name == given)
            .ok_or_else(|| format!("{} has no {given}", fetch.package))?,
    };
    if names.len() != hashes.len() {
        return Err(format!(
            "metadata names {} apks and {} hashes for {}",
            names.len(),
            hashes.len(),
            fetch.package
        ));
    }
    let label = match (variant.get("label"), variant.get("versionName")) {
        (Some(Value::String(label)), Some(Value::String(name))) => format!("{label} {name}"),
        (Some(Value::String(label)), _) => label.clone(),
        _ => format!("{} {version}", fetch.package),
    };
    let repo = fetch.metadata.rsplit_once('/').map_or("", |(head, _)| head);
    let url = fill(
        &fetch.url,
        &[
            ("repo", repo),
            ("package", &fetch.package),
            ("version", &version),
            ("apk", &names[which]),
        ],
    );
    Ok(Wanted {
        url,
        sha256: hashes[which].clone(),
        label,
        signatures: package
            .get("signatures")
            .map(strings_of)
            .unwrap_or_default(),
    })
}

/// refuse an apk the metadata would not have named, either because it is not
/// the file whose digest it gave or because it is not signed by a certificate
/// it says the package is signed by
pub fn check(bytes: &[u8], wanted: &Wanted) -> Result<()> {
    checksum::check(bytes, &wanted.sha256, &wanted.url)?;
    if wanted.signatures.is_empty() {
        return Ok(());
    }
    let signers = apk::signers(bytes)?;
    if signers.is_empty() {
        return Err(format!(
            "{}: not signed with an apk signing block, so its signer cannot be checked \
             against the {}",
            wanted.url,
            wanted.signatures.len()
        ));
    }
    if signers.iter().any(|each| wanted.signatures.contains(each)) {
        return Ok(());
    }
    Err(format!(
        "{}: signed by {}, which is not a signer the metadata names ({})",
        wanted.url,
        signers.join(" or "),
        wanted.signatures.join(", ")
    ))
}

/// the document and the signature appended over it, which sit either side of
/// the document's last brace
fn split(document: &[u8]) -> Result<(&[u8], Vec<u8>)> {
    let end = document
        .iter()
        .rposition(|byte| *byte == b'}')
        .ok_or("metadata has no json in it")?
        + 1;
    let tail = String::from_utf8_lossy(&document[end..]).trim().to_string();
    if tail.is_empty() {
        return Err("metadata is not signed".to_string());
    }
    Ok((&document[..end], from_base64(&tail)?))
}

/// refuse a document a key does not sign, which is the whole point of it
fn verify(body: &[u8], signature: &[u8], key: &str, source: &str) -> Result<()> {
    let key =
        from_base64(key).map_err(|why| format!("{source}: the key is not readable: {why}"))?;
    let (name, public) = parts(&key, "key")?;
    let (signed_by, made) = parts(signature, "signature")?;
    if name != signed_by {
        return Err(format!(
            "{source}: signed by a key named {}, which is not the configured one named {}",
            show(signed_by),
            show(name)
        ));
    }
    let public: [u8; 32] = public.try_into().map_err(|_| {
        format!(
            "{source}: the key is {} bytes, not the 32 an ed25519 key is",
            public.len()
        )
    })?;
    let made: [u8; 64] = made.try_into().map_err(|_| {
        format!(
            "{source}: the signature is {} bytes, not the 64 an ed25519 signature is",
            made.len()
        )
    })?;
    let key =
        VerifyingKey::from_bytes(&public).map_err(|_| format!("{source}: not a public key"))?;
    key.verify_strict(body, &Signature::from(&made))
        .map_err(|_| format!("{source}: not signed by the key the config names"))
}

/// the algorithm, key name and body of a signify key or signature
fn parts<'a>(bytes: &'a [u8], what: &str) -> Result<(&'a [u8], &'a [u8])> {
    if bytes.len() <= HEADER || &bytes[..2] != ALGORITHM {
        return Err(format!(
            "a signify {what} starts with the algorithm and the key name, this one is {} bytes",
            bytes.len()
        ));
    }
    Ok((&bytes[2..HEADER], &bytes[HEADER..]))
}

/// a signify key name, which is bytes a repository chose and so may print as
/// nothing sensible at all
fn show(name: &[u8]) -> String {
    if name.iter().all(|byte| byte.is_ascii_graphic()) {
        return String::from_utf8_lossy(name).to_string();
    }
    name.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn from_base64(text: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .map_err(|why| format!("{why}, decoding base64"))
}

/// the version to read, which is the newest unless the config names one
fn pick_version(variants: &serde_json::Map<String, Value>, asked: &str) -> Result<String> {
    if !asked.is_empty() {
        if variants.contains_key(asked) {
            return Ok(asked.to_string());
        }
        return Err(format!("no version {asked} to read"));
    }
    variants
        .keys()
        .max_by_key(|version| version.parse::<u64>().unwrap_or_default())
        .cloned()
        .ok_or("metadata lists no versions".to_string())
}

fn strings(held: &Value, name: &str) -> Result<Vec<String>> {
    held.get(name)
        .map(strings_of)
        .filter(|found| !found.is_empty())
        .ok_or_else(|| format!("metadata lists no {name}"))
}

fn strings_of(held: &Value) -> Vec<String> {
    held.as_array()
        .map(|list| {
            list.iter()
                .filter_map(|each| each.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// a url template with what is known about the apk put into it
fn fill(template: &str, values: &[(&str, &str)]) -> String {
    values
        .iter()
        .fold(template.to_string(), |url, (name, value)| {
            url.replace(&format!("{{{name}}}"), value)
        })
}

#[cfg(test)]
mod tests {
    use super::{split, wanted};
    use crate::config::Fetch;
    use crate::fixture::signed_apk;
    use base64::Engine as _;
    use ed25519_dalek::Signer as _;

    const BODY: &str = r#"{"time":"now","packages":{"com.example.app":{"signatures":["c5"],"variants":{"176663454":{"versionCode":176663454,"versionName":"17.6","label":"Example","apks":["base.apk","split_config.arm64_v8a.apk"],"apkHashes":["aa","bb"]},"179664044":{"versionCode":179664044,"versionName":"17.9","label":"Example","apks":["base.apk"],"apkHashes":["cc"]}}},"com.other.app":{"signatures":[],"variants":{"1":{"apks":["base.apk"],"apkHashes":["dd"]}}}}}"#;

    fn document(key: &[u8; 32], body: &str) -> String {
        sign(key, b"key-name", body)
    }

    fn sign(key: &[u8; 32], name: &[u8; 8], body: &str) -> String {
        let signer = ed25519_dalek::SigningKey::from_bytes(key);
        let mut signature = b"Ed".to_vec();
        signature.extend(name);
        signature.extend(signer.sign(body.as_bytes()).to_bytes());
        format!(
            "{body}\n{}",
            base64::engine::general_purpose::STANDARD.encode(&signature)
        )
    }

    fn fetch() -> Fetch {
        let key = b"Edkey-name"
            .to_vec()
            .into_iter()
            .chain(public().to_vec())
            .collect::<Vec<u8>>();
        Fetch {
            metadata: "https://apps.example.org/metadata.1.0.sjson".to_string(),
            key: base64::engine::general_purpose::STANDARD.encode(key),
            package: "com.example.app".to_string(),
            ..Fetch::default()
        }
    }

    /// the public half of the one signing key these tests use
    fn public() -> [u8; 32] {
        ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])
            .verifying_key()
            .to_bytes()
    }

    #[test]
    fn the_newest_version_is_the_one_asked_for() {
        let made = wanted(document(&[7u8; 32], BODY).as_bytes(), &fetch()).unwrap();
        assert_eq!(
            made.url,
            "https://apps.example.org/packages/com.example.app/179664044/base.apk"
        );
        assert_eq!(made.sha256, "cc");
        assert_eq!(made.label, "Example 17.9");
        assert_eq!(made.signatures, vec!["c5".to_string()]);
    }

    #[test]
    fn a_version_and_an_apk_can_be_asked_for_by_name() {
        let mut asked = fetch();
        asked.version = "176663454".to_string();
        asked.apk = "split_config.arm64_v8a.apk".to_string();
        let made = wanted(document(&[7u8; 32], BODY).as_bytes(), &asked).unwrap();
        assert_eq!(
            made.url,
            "https://apps.example.org/packages/com.example.app/176663454/split_config.arm64_v8a.apk"
        );
        assert_eq!(made.sha256, "bb");
        assert_eq!(made.label, "Example 17.6");
    }

    #[test]
    fn a_document_that_is_not_signed_or_not_signed_right_is_refused() {
        let signed = document(&[7u8; 32], BODY);
        assert_eq!(
            split(BODY.as_bytes()).expect_err("unsigned"),
            "metadata is not signed"
        );
        // one byte of the document changed after it was signed
        let tampered = signed.replace("17.9", "17.8");
        let why = wanted(tampered.as_bytes(), &fetch()).expect_err("a bad signature");
        assert!(why.contains("not signed by the key"), "{why}");
        // a document signed by another key, which says so in its header
        let other = wanted(sign(&[9u8; 32], b"otherkey", BODY).as_bytes(), &fetch())
            .expect_err("another key");
        assert!(other.contains("not the configured one"), "{other}");
    }

    #[test]
    fn a_package_or_a_version_that_is_not_there_is_refused() {
        let mut asked = fetch();
        asked.package = "com.nope.app".to_string();
        assert!(
            wanted(document(&[7u8; 32], BODY).as_bytes(), &asked)
                .err()
                .unwrap()
                .contains("no com.nope.app")
        );
        asked = fetch();
        asked.version = "999".to_string();
        assert!(
            wanted(document(&[7u8; 32], BODY).as_bytes(), &asked)
                .err()
                .unwrap()
                .contains("no version 999")
        );
        asked = fetch();
        asked.apk = "nope.apk".to_string();
        assert!(
            wanted(document(&[7u8; 32], BODY).as_bytes(), &asked)
                .err()
                .unwrap()
                .contains("no nope.apk")
        );
    }

    #[test]
    fn an_apk_is_only_taken_when_it_is_the_apk_named_and_signed_right() {
        use crate::checksum::Digest;
        use crate::metadata::{Wanted, check};
        let leaf = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/leaf.der"
        ))
        .unwrap();
        let signed = signed_apk(&[], &[], &[&leaf]);
        let named = Wanted {
            url: "https://apps.example.org/base.apk".to_string(),
            sha256: Digest::Sha256.text(&signed),
            label: "Example 17.9".to_string(),
            signatures: vec![Digest::Sha256.text(&leaf)],
        };
        check(&signed, &named).unwrap();
        let mut other = named.clone();
        other.sha256 = "0".repeat(64);
        assert!(check(&signed, &other).err().unwrap().contains("mismatch"));
        // an apk signed by nobody cannot be an apk whose signers are named
        let unsigned = crate::fixture::apk(&[], &[]);
        let unsigned_named = Wanted {
            sha256: Digest::Sha256.text(&unsigned),
            ..named.clone()
        };
        assert!(
            check(&unsigned, &unsigned_named)
                .err()
                .unwrap()
                .contains("apk signing block")
        );
        // where the metadata names no signers, the digest is all there is to check
        let anyone = Wanted {
            signatures: Vec::new(),
            ..unsigned_named
        };
        check(&unsigned, &anyone).unwrap();
    }
}
