//! the cipher a config names, run without an openssl command
//!
//! a config has always been able to name a cipher as a command, which is how it
//! reaches whatever the openssl command knows. that is kept, and the block
//! ciphers these apps actually use are built in, so the same config runs where
//! no command can be run at all: in a browser.

use aes::cipher::consts::U16;
use aes::cipher::{BlockCipherDecrypt, KeyInit};

use crate::der::Result;
use crate::mixer;

/// a cipher, either one this tool runs itself or a command it asks
#[derive(Clone, Debug)]
pub enum Cipher {
    Aes128Cbc,
    Aes192Cbc,
    Aes256Cbc,
    /// a command, which only a tool with a shell can run
    Command(Vec<String>),
}

impl Cipher {
    /// the cipher a config's [derive] decrypt names: a built-in by name, or a
    /// command when it says nothing the tool runs itself
    pub fn named(args: &[String]) -> Result<Cipher> {
        for part in args {
            let word = part.to_ascii_lowercase();
            for name in ["128", "192", "256"] {
                if word.contains(&format!("aes-{name}-cbc")) || word == format!("aes{name}cbc") {
                    return Ok(match name {
                        "128" => Cipher::Aes128Cbc,
                        "192" => Cipher::Aes192Cbc,
                        _ => Cipher::Aes256Cbc,
                    });
                }
            }
        }
        if args.is_empty() {
            return Err("config: derive.decrypt names no cipher".to_string());
        }
        Ok(Cipher::Command(args.to_vec()))
    }

    /// what a blob holds, opened with the key and iv a state was cut into
    pub fn open(&self, key: &str, iv: &str, blob: &[u8]) -> Result<Vec<u8>> {
        let (key, iv) = (mixer::from_hex(key)?, mixer::from_hex(iv)?);
        match self {
            Cipher::Aes128Cbc => aes_cbc::<aes::Aes128>(&key, &iv, blob),
            Cipher::Aes192Cbc => aes_cbc::<aes::Aes192>(&key, &iv, blob),
            Cipher::Aes256Cbc => aes_cbc::<aes::Aes256>(&key, &iv, blob),
            Cipher::Command(command) => run(command, &key, &iv, blob),
        }
    }
}

/// aes in cbc mode, block by block: each block is decrypted on its own and then
/// folded into the ciphertext block before it, which is what makes the mode
fn aes_cbc<D>(key: &[u8], iv: &[u8], blob: &[u8]) -> Result<Vec<u8>>
where
    D: KeyInit + BlockCipherDecrypt<BlockSize = U16>,
{
    if blob.is_empty() || !blob.len().is_multiple_of(16) {
        return Ok(Vec::new());
    }
    if key.len() != D::key_size() {
        return Err(format!(
            "cipher: a key of {} bytes, not {}",
            key.len(),
            D::key_size()
        ));
    }
    let cipher = D::new_from_slice(key).map_err(|why| format!("cipher: {why}"))?;
    let mut previous: [u8; 16] = iv
        .get(..16)
        .map(|each| each.try_into().expect("sixteen bytes"))
        .unwrap_or([0; 16]);
    let mut opened = Vec::with_capacity(blob.len());
    for made in blob.as_chunks::<16>().0 {
        let made = *made;
        let mut plain = made;
        cipher.decrypt_block((&mut plain).into());
        for (byte, before) in plain.iter_mut().zip(previous) {
            *byte ^= before;
        }
        opened.extend(plain);
        previous = made;
    }
    strip_padding(&mut opened);
    Ok(opened)
}

/// take pkcs7 padding off the end, if it is padding: a wrong key leaves
/// nonsense there, which is a miss the search walks past rather than a failure
fn strip_padding(bytes: &mut Vec<u8>) {
    let last = *bytes.last().unwrap_or(&0) as usize;
    if last == 0 || last > bytes.len() {
        return;
    }
    if bytes[bytes.len() - last..]
        .iter()
        .all(|each| *each as usize == last)
    {
        bytes.truncate(bytes.len() - last);
    }
}

/// ask a command to open a blob, where a shell exists to ask
#[cfg(not(target_arch = "wasm32"))]
fn run(command: &[String], key: &[u8], iv: &[u8], blob: &[u8]) -> Result<Vec<u8>> {
    use std::io::Write as _;
    use std::process::{Command as Shell, Stdio};
    let filled = fill(command, key, iv)?;
    let mut child = Shell::new(&filled[0])
        .args(&filled[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|why| format!("cipher: {why}"))?;
    child
        .stdin
        .as_mut()
        .expect("a piped stdin")
        .write_all(blob)
        .map_err(|why| format!("cipher: {why}"))?;
    let done = child
        .wait_with_output()
        .map_err(|why| format!("cipher: {why}"))?;
    Ok(done.stdout)
}

#[cfg(target_arch = "wasm32")]
fn run(command: &[String], _key: &[u8], _iv: &[u8], _blob: &[u8]) -> Result<Vec<u8>> {
    Err(format!(
        "config: {} cannot run here, where there is no shell: name a built-in cipher instead, such as \"aes-256-cbc\"",
        command.join(" ")
    ))
}

/// the placeholders a config's decrypt command is filled with: the state's own
/// bytes as hex
pub fn fill(command: &[String], key: &[u8], iv: &[u8]) -> Result<Vec<String>> {
    let (key, iv) = (mixer::to_hex(key), mixer::to_hex(iv));
    let mut filled = Vec::new();
    for part in command {
        let mut part = part.clone();
        for (name, value) in [
            ("{key}", key.as_str()),
            ("{iv}", iv.as_str()),
            ("{state}", format!("{key}{iv}").as_str()),
        ] {
            part = part.replace(name, value);
        }
        if let Some(start) = part.find('{')
            && let Some(end) = part[start..].find('}')
        {
            return Err(format!(
                "config: derive.decrypt names {{{}}}, of which only key, iv and state are filled in",
                &part[start + 1..start + end]
            ));
        }
        filled.push(part);
    }
    Ok(filled)
}

#[cfg(test)]
mod tests {
    use super::{Cipher, fill, strip_padding};
    use crate::mixer;

    const KEY: &str = "00112233445566778899aabbccddeeff";
    const IV: &str = "ffeeddccbbaa99887766554433221100";
    const PLAIN: &[u8] = b"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n";

    #[test]
    fn a_cipher_is_named_by_what_it_is_called() {
        let named = |parts: &[&str]| {
            Cipher::named(
                &parts
                    .iter()
                    .map(|each| each.to_string())
                    .collect::<Vec<String>>(),
            )
            .unwrap()
        };
        assert!(matches!(
            named(&["openssl", "enc", "-aes-256-cbc", "-d"]),
            Cipher::Aes256Cbc
        ));
        assert!(matches!(named(&["aes-128-cbc"]), Cipher::Aes128Cbc));
        assert!(matches!(
            named(&["openssl", "enc", "-aes-192-cbc"]),
            Cipher::Aes192Cbc
        ));
        assert!(matches!(named(&["openssl", "enc"]), Cipher::Command(_)));
        assert!(Cipher::named(&[]).is_err());
    }

    #[test]
    fn a_blob_opens_with_the_key_it_was_made_with() {
        let made = seal(
            &mixer::from_hex(KEY).unwrap(),
            &mixer::from_hex(IV).unwrap(),
            PLAIN,
        );
        let opened = Cipher::Aes128Cbc.open(KEY, IV, &made).unwrap();
        assert_eq!(opened, PLAIN);
        // a wrong key opens nothing worth reading, which is a miss and not a failure
        let wrong = Cipher::Aes128Cbc
            .open(&mixer::to_hex(&[0u8; 16]), IV, &made)
            .unwrap();
        assert!(!String::from_utf8_lossy(&wrong).contains("BEGIN PRIVATE KEY"));
    }

    #[test]
    fn a_key_of_the_wrong_length_is_a_config_mistake() {
        assert!(
            Cipher::Aes256Cbc
                .open(KEY, IV, &[0u8; 16])
                .is_err_and(|why| why.contains("16 bytes, not 32"))
        );
    }

    #[test]
    fn a_blob_that_is_not_a_whole_number_of_blocks_is_left_alone() {
        assert_eq!(
            Cipher::Aes128Cbc.open(KEY, IV, b"short").unwrap(),
            Vec::<u8>::new()
        );
        assert!(
            Cipher::Aes128Cbc
                .open("nothex", IV, b"0123456789abcdef")
                .is_err()
        );
    }

    #[test]
    fn padding_comes_off_only_when_it_is_padding() {
        let mut padded = b"secret".to_vec();
        padded.extend(vec![10u8; 10]);
        strip_padding(&mut padded);
        assert_eq!(padded, b"secret".to_vec());
        let mut nonsense = b"secret".to_vec();
        nonsense.push(0x7f);
        strip_padding(&mut nonsense);
        assert_eq!(nonsense, b"secret\x7f".to_vec());
    }

    #[test]
    fn a_command_is_filled_with_the_state_as_hex() {
        let key = mixer::from_hex(KEY).unwrap();
        let iv = mixer::from_hex(IV).unwrap();
        let filled = fill(
            &[
                "openssl".into(),
                "enc".into(),
                "-d".into(),
                "-K".into(),
                "{key}".into(),
                "-iv".into(),
                "{iv}".into(),
            ],
            &key,
            &iv,
        )
        .unwrap();
        assert_eq!(filled[4], KEY);
        assert_eq!(
            fill(&["{state}".into()], &key, &iv).unwrap()[0],
            format!("{KEY}{IV}")
        );
        assert!(
            fill(&["{nothing}".into()], &key, &iv)
                .is_err_and(|why| why.contains("only key, iv and state"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_command_is_asked_with_the_blob_on_its_input() {
        // cat stands in for the openssl command, so the asking is what is tested
        let cipher = Cipher::Command(vec!["cat".into()]);
        assert_eq!(cipher.open(KEY, IV, PLAIN).unwrap(), PLAIN);
        assert!(
            Cipher::Command(vec!["no-such-command-here".into()])
                .open(KEY, IV, PLAIN)
                .is_err()
        );
    }

    /// aes-128-cbc, padded as an app pads, to have something to open
    fn seal(key: &[u8], iv: &[u8], plain: &[u8]) -> Vec<u8> {
        use aes::cipher::{BlockCipherEncrypt, KeyInit};
        let cipher = aes::Aes128::new_from_slice(key).unwrap();
        let pad = 16 - plain.len() % 16;
        let mut padded = plain.to_vec();
        padded.extend(vec![pad as u8; pad]);
        let mut previous: [u8; 16] = iv[..16].try_into().unwrap();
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
}
