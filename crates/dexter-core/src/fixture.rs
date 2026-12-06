//! an apk of our own making, for the tests that need one without downloading
//! one: a zip whose one dex holds pems escaped the way a string pool escapes
//! them, and byte[] literals with the header a dex gives them

/// a zip with the entries given, each stored or deflated as an apk has both
pub fn zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
    build(entries, &[])
}

/// a zip with the entries given and a signing block put between them and the
/// central directory, which is the only place one can go
pub fn build(entries: &[(&str, &[u8], bool)], block: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, bytes, deflate) in entries {
        let offset = out.len();
        let stored = if *deflate {
            deflate_bytes(bytes)
        } else {
            bytes.to_vec()
        };
        out.extend(b"PK\x03\x04");
        out.extend([20, 0, 0, 0]);
        out.push(if *deflate { 8 } else { 0 });
        out.push(0);
        out.extend([0; 4]); // when it was written
        out.extend([0; 4]); // crc, which this tool does not check
        out.extend((stored.len() as u32).to_le_bytes());
        out.extend((bytes.len() as u32).to_le_bytes());
        out.extend((name.len() as u16).to_le_bytes());
        out.extend([0; 2]); // of what the extra is
        out.extend(name.as_bytes());
        out.extend(&stored);
        central.push((name, offset, stored, *deflate, bytes));
    }
    out.extend(block);
    let directory = out.len();
    for (name, offset, stored, deflate, bytes) in &central {
        out.extend(b"PK\x01\x02");
        out.extend([20, 0]); // made by
        out.extend([20, 0]); // needed to read
        out.extend([0; 2]); // flags
        out.extend([if *deflate { 8 } else { 0 }, 0]); // method
        out.extend([0; 4]); // when it was written
        out.extend([0; 4]); // crc, which this tool does not check
        out.extend((stored.len() as u32).to_le_bytes());
        out.extend((bytes.len() as u32).to_le_bytes());
        out.extend((name.len() as u16).to_le_bytes());
        out.extend([0; 2]); // of what the extra is
        out.extend([0; 2]); // of what the comment is
        out.extend([0; 2]); // which disk
        out.extend([0; 2]); // internal attributes
        out.extend([0; 4]); // external attributes
        out.extend((*offset as u32).to_le_bytes());
        out.extend(name.as_bytes());
    }
    out.extend(b"PK\x05\x06");
    out.extend([0; 4]);
    out.extend((central.len() as u16).to_le_bytes());
    out.extend((central.len() as u16).to_le_bytes());
    out.extend(((out.len() - directory) as u32).to_le_bytes());
    out.extend((directory as u32).to_le_bytes());
    out.extend([0; 2]);
    out
}

/// the code of an apk: padding, then each pem escaped, then each literal
pub fn code(pems: &[&str], literals: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![0u8; 13];
    for pem in pems {
        out.extend(pem.replace('\n', "\\n").as_bytes());
        out.push(0);
    }
    out.extend(vec![0u8; 7]);
    for literal in literals {
        out.extend(literal_bytes(literal));
    }
    out
}

/// a byte[] literal of a dex
pub fn literal_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = b"\0\x03\x01\0".to_vec();
    out.extend((bytes.len() as u32).to_le_bytes());
    out.extend(bytes);
    out
}

/// an apk holding the pems and literals given, as an app of our own would
pub fn apk(pems: &[&str], literals: &[&[u8]]) -> Vec<u8> {
    zip(&[
        ("classes.dex", &code(pems, literals), false),
        ("AndroidManifest.xml", b"<binary manifest/>", false),
    ])
}

/// an apk signing block holding the certificates given, in the shape a v2 block
/// has: a scheme pair whose data is a sequence of the certificates
pub fn signing_block(certs: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for cert in certs {
        body.extend(*cert);
    }
    let mut data = Vec::new();
    crate::der::write(&mut data, 0x30, &body);
    let mut pairs = Vec::new();
    pairs.extend(((data.len() + 4) as u64).to_le_bytes());
    pairs.extend(0x7109_871au32.to_le_bytes());
    pairs.extend(&data);
    let size = (pairs.len() + 24) as u64;
    let mut out = size.to_le_bytes().to_vec();
    out.extend(&pairs);
    out.extend(size.to_le_bytes());
    out.extend(b"APK Sig Block 42");
    out
}

/// an apk signed the modern way, so that its signer can be named
pub fn signed_apk(pems: &[&str], literals: &[&[u8]], certs: &[&[u8]]) -> Vec<u8> {
    build(
        &[
            ("classes.dex", &code(pems, literals), false),
            ("AndroidManifest.xml", b"<binary manifest/>", false),
        ],
        &signing_block(certs),
    )
}

/// aes-cbc with pkcs7 padding, keyed by the state an app mixed, so a test can
/// make a blob the way an app does rather than the way the tool opens it
pub fn seal(key: &[u8], iv: &[u8], plain: &[u8]) -> Vec<u8> {
    use aes::cipher::{BlockCipherEncrypt, KeyInit};
    let cipher = aes::Aes128::new_from_slice(key).expect("a sixteen byte key");
    let pad = 16 - plain.len() % 16;
    let mut padded = plain.to_vec();
    padded.extend(vec![pad as u8; pad]);
    let mut previous: [u8; 16] = iv[..16].try_into().expect("a sixteen byte iv");
    let mut made = Vec::new();
    for block in padded.as_chunks::<16>().0 {
        let mut block = *block;
        for (byte, before) in block.iter_mut().zip(previous) {
            *byte ^= before;
        }
        cipher.encrypt_block((&mut block).into());
        made.extend(block);
        previous = block;
    }
    made
}

fn deflate_bytes(bytes: &[u8]) -> Vec<u8> {
    use flate2::Compression;
    use flate2::write::DeflateEncoder;
    use std::io::Write;
    let mut out = Vec::new();
    DeflateEncoder::new(&mut out, Compression::default())
        .write_all(bytes)
        .unwrap();
    out
}
