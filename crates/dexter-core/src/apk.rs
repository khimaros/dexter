//! reading an apk, which is a zip whose code is its dex files
//!
//! only the entries a config calls code are read, and only their bytes are
//! handed on: an apk is a container, and what matters is what a dex holds.

use flate2::read::DeflateDecoder;
use std::io::Read;

use crate::der::Result;
use crate::patterns::Pattern;

const END_OF_CENTRAL: &[u8] = b"PK\x05\x06";
const CENTRAL: &[u8] = b"PK\x01\x02";
const LOCAL: &[u8] = b"PK\x03\x04";
/// the last bytes of a zip, where the end of the central directory is
const TAIL: usize = 66_000;
/// what an apk signing block is signed off with, just before the directory
const SIGNING_MAGIC: &[u8] = b"APK Sig Block 42";
fn u64le(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

fn u16(bytes: &[u8], at: usize) -> usize {
    u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()) as usize
}

fn u32(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
}

/// the sha-256 of every certificate an apk was signed with, as the android
/// tooling prints them, which is what a repository's metadata names by. an apk
/// signed the old way, with nothing but a signature in META-INF, has none
pub fn signers(apk: &[u8]) -> Result<Vec<String>> {
    let Some(block) = signing_block(apk)? else {
        return Ok(Vec::new());
    };
    let mut made: Vec<String> = Vec::new();
    certificates(block, &mut made);
    Ok(made)
}

/// the certificates anywhere in a block of them, which is a sequence of them,
/// a sequence of sequences of them, or nothing but the record bytes between
fn certificates(block: &[u8], made: &mut Vec<String>) {
    let mut at = 0;
    while at + 4 < block.len() {
        match crate::der::read(block, at) {
            Ok(tlv) if tlv.tag == 0x30 => {
                match crate::certs::Cert::read_der(tlv.raw) {
                    Ok(_) => {
                        let digest = digest(tlv.raw);
                        if !made.contains(&digest) {
                            made.push(digest);
                        }
                    }
                    Err(_) => certificates(tlv.value, made),
                }
                at += tlv.raw.len();
            }
            _ => at += 1,
        }
    }
}

/// where an apk's signing block is, between its entries and its central
/// directory, which is where the certificates the apk was signed with are kept
fn signing_block(apk: &[u8]) -> Result<Option<&[u8]>> {
    let central = central_directory(apk)?;
    let magic = central
        .checked_sub(16)
        .and_then(|at| apk.get(at..central))
        .unwrap_or(b"");
    if magic != SIGNING_MAGIC {
        return Ok(None);
    }
    let size_at = central
        .checked_sub(24)
        .ok_or("apk: a signing block that reaches before the apk")?;
    let size = usize::try_from(u64le(apk, size_at))
        .map_err(|_| "apk: a signing block that reaches before the apk")?;
    if size < 24 {
        return Err("apk: a signing block smaller than its trailer".to_string());
    }
    let start = size
        .checked_add(8)
        .and_then(|total| central.checked_sub(total))
        .ok_or("apk: a signing block that reaches before the apk")?;
    Ok(Some(&apk[start + 8..size_at]))
}

fn digest(bytes: &[u8]) -> String {
    use sha2::{Digest as _, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// the raw bytes of every entry of an apk the pattern says is code, in the
/// order the apk lists them
pub fn regions(apk: &[u8], entry: &Pattern) -> Result<Vec<Vec<u8>>> {
    let central = central_directory(apk)?;
    let mut found = Vec::new();
    let mut at = central;
    while at.checked_add(4).and_then(|end| apk.get(at..end)) == Some(CENTRAL) {
        let (name, method, compressed, size, local, step) = directory(apk, at)?;
        if entry.is_match(&name) {
            found.push(read_entry(apk, local, method, compressed, size)?);
        }
        at = at
            .checked_add(step)
            .ok_or("apk: a central directory entry runs past the file")?;
    }
    Ok(found)
}

/// where the central directory begins
pub fn central_directory(apk: &[u8]) -> Result<usize> {
    let floor = apk.len().saturating_sub(TAIL);
    let end = (floor..apk.len().saturating_sub(3))
        .rev()
        .find(|at| apk.get(*at..*at + 4) == Some(END_OF_CENTRAL))
        .ok_or("apk: no end of central directory, so this is not a zip")?;
    let tail = end
        .checked_add(22)
        .and_then(|to| apk.get(end..to))
        .ok_or("apk: the end of the central directory is cut short")?;
    let total = u16(tail, 10);
    let size = u32(tail, 12);
    let offset = u32(tail, 16);
    if total == 0xFFFF || offset == 0xFFFFFFFF {
        return Err("apk: a zip this large (zip64) is not read".to_string());
    }
    let finish = offset
        .checked_add(size)
        .ok_or("apk: the central directory points outside the file")?;
    let minimum = total
        .checked_mul(46)
        .ok_or("apk: the central directory points outside the file")?;
    let central = offset..finish;
    if apk.get(central.clone()).is_none() || central.len() < minimum {
        return Err("apk: the central directory points outside the file".to_string());
    }
    Ok(central.start)
}

/// one central directory entry: its name, how it is stored, where, and its total length
fn directory(apk: &[u8], at: usize) -> Result<(Vec<u8>, u16, usize, usize, usize, usize)> {
    let fixed = at
        .checked_add(46)
        .and_then(|to| apk.get(at..to))
        .ok_or("apk: a central directory entry is cut short")?;
    let name_len = u16(fixed, 28);
    let extra_len = u16(fixed, 30);
    let comment_len = u16(fixed, 32);
    let method = u16(fixed, 10) as u16;
    let compressed = u32(fixed, 20);
    let size = u32(fixed, 24);
    let local = u32(fixed, 42);
    let name_end = at
        .checked_add(46)
        .and_then(|from| from.checked_add(name_len))
        .ok_or("apk: an entry name is cut short")?;
    let name = apk
        .get(at + 46..name_end)
        .ok_or("apk: an entry name is cut short")?
        .to_vec();
    if fixed[8] & 0x01 != 0 {
        return Err(format!(
            "apk: the entry {} is encrypted",
            String::from_utf8_lossy(&name)
        ));
    }
    let step = 46usize
        .checked_add(name_len)
        .and_then(|n| n.checked_add(extra_len))
        .and_then(|n| n.checked_add(comment_len))
        .ok_or("apk: a central directory entry runs past the file")?;
    Ok((name, method, compressed, size, local, step))
}

/// the bytes of one entry, inflated when the apk compressed it
fn read_entry(
    apk: &[u8],
    local: usize,
    method: u16,
    compressed: usize,
    size: usize,
) -> Result<Vec<u8>> {
    let head = local
        .checked_add(30)
        .and_then(|to| apk.get(local..to))
        .ok_or("apk: a local header is cut short")?;
    if &head[..4] != LOCAL {
        return Err("apk: an entry does not begin where the directory says".to_string());
    }
    let from = local
        .checked_add(30)
        .and_then(|n| n.checked_add(u16(head, 26)))
        .and_then(|n| n.checked_add(u16(head, 28)))
        .ok_or("apk: an entry's bytes are outside the file")?;
    let end = from
        .checked_add(compressed)
        .ok_or("apk: an entry's bytes are outside the file")?;
    let stored = apk
        .get(from..end)
        .ok_or("apk: an entry's bytes are outside the file")?;
    match method {
        0 => Ok(stored.to_vec()),
        8 => {
            let mut out = Vec::with_capacity(size);
            DeflateDecoder::new(stored)
                .read_to_end(&mut out)
                .map_err(|why| format!("apk: an entry would not inflate: {why}"))?;
            Ok(out)
        }
        other => Err(format!("apk: compression method {other} is not read")),
    }
}

#[cfg(test)]
mod tests {
    use super::{regions, signers};
    use crate::fixture::{apk, signed_apk, zip};
    use crate::patterns::Pattern;

    #[test]
    fn reads_the_entries_a_config_calls_code() {
        let found = regions(
            &apk(
                &["-----BEGIN CERTIFICATE-----\nno\n-----END CERTIFICATE-----\n"],
                &[],
            ),
            &Pattern::whole(r"classes\d*\.dex").unwrap(),
        )
        .unwrap();
        assert_eq!(found.len(), 1);
        assert!(String::from_utf8_lossy(&found[0]).contains("BEGIN CERTIFICATE"));
    }

    #[test]
    fn reads_a_deflated_entry_too() {
        let long =
            b"code that compresses, and goes on for long enough to be worth compressing".to_vec();
        let packed = zip(&[("classes.dex", long.as_slice(), true)]);
        let found = regions(&packed, &Pattern::whole("classes.dex").unwrap()).unwrap();
        assert_eq!(found[0], long);
    }

    #[test]
    fn an_apk_signed_the_modern_way_names_its_signer() {
        // the gearhead apk, whose signer digest the grapheneos repository names
        let Some(home) = std::env::var_os("HOME") else {
            return eprintln!("no HOME set to look for a cached apk");
        };
        let path = std::path::Path::new(&home)
            .join(".cache/behead/apk/com.google.android.projection.gearhead");
        let Some(newest) = crate::glob::expand(&path.join("*/base.apk").display().to_string())
            .into_iter()
            .next()
        else {
            return eprintln!("no cached apk to check a signer against");
        };
        let apk = std::fs::read(newest).unwrap();
        let signers = signers(&apk).unwrap();
        assert!(!signers.is_empty(), "{signers:?}");
        assert!(
            signers.contains(
                &"1ca8dcc0bed3cbd872d2cb791200c0292ca9975768a82d676b8b424fb65b5295".to_string()
            ),
            "{signers:?}"
        );
    }

    #[test]
    fn an_apk_of_our_own_has_no_signer_to_name() {
        assert_eq!(signers(&apk(&[], &[])).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn an_apk_signed_with_a_certificate_names_it() {
        use sha2::{Digest as _, Sha256};
        let leaf = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/leaf.der"
        ))
        .unwrap();
        let made = signed_apk(&[], &[], &[&leaf]);
        let wanted = Sha256::digest(&leaf)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert_eq!(signers(&made).unwrap(), vec![wanted]);
    }

    #[test]
    fn refuses_what_is_not_an_apk() {
        assert!(regions(b"not a zip at all", &Pattern::new(".").unwrap()).is_err());
    }

    #[test]
    fn reads_entries_after_one_with_a_central_extra_field() {
        // add a four-byte extra field to the first central directory header, as
        // real apks carry for alignment or zip64 metadata
        let mut packed = zip(&[
            ("classes.dex", b"first", false),
            ("classes2.dex", b"second", false),
        ]);
        let central = super::central_directory(&packed).unwrap();
        let extra = [0x01, 0x02, 0x03, 0x04];
        packed[central + 30..central + 32].copy_from_slice(&(extra.len() as u16).to_le_bytes());
        let after_name = central + 46 + "classes.dex".len();
        packed.splice(after_name..after_name, extra);
        let eocd = packed.len() - 22;
        let size = u32::from_le_bytes(packed[eocd + 12..eocd + 16].try_into().unwrap())
            + extra.len() as u32;
        packed[eocd + 12..eocd + 16].copy_from_slice(&size.to_le_bytes());
        let found = regions(&packed, &Pattern::whole(r"classes\d*\.dex").unwrap()).unwrap();
        assert_eq!(found, vec![b"first".to_vec(), b"second".to_vec()]);
    }

    #[test]
    fn refuses_a_malformed_signing_block() {
        // magic right at offset 0 with central directory at 16: no room for a size
        let short = crate::fixture::build(&[], b"APK Sig Block 42");
        assert!(signers(&short).is_err());
        // a declared block size smaller than its own trailer (24 bytes)
        let mut tiny = 8u64.to_le_bytes().to_vec();
        tiny.extend(b"APK Sig Block 42");
        let bad = crate::fixture::build(&[], &tiny);
        assert!(signers(&bad).is_err());
    }
}
