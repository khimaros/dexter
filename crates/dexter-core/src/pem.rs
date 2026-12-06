//! pem: base64 between markers, as an app and the openssl command keep keys

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::der::Result;

/// the base64 of the first block of a pem, with the label it was wrapped under
pub fn decode(pem: &str) -> Result<(String, Vec<u8>)> {
    let begin = pem.find("-----BEGIN ").ok_or("pem: no BEGIN marker")?;
    let rest = &pem[begin + "-----BEGIN ".len()..];
    let (label, rest) = rest
        .split_once("-----")
        .ok_or("pem: an unfinished BEGIN marker")?;
    let end = rest.find("-----END ").ok_or("pem: no END marker")?;
    let body: String = rest[..end]
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect();
    let der = STANDARD
        .decode(&body)
        .map_err(|why| format!("pem: {label} is not base64: {why}"))?;
    Ok((label.to_string(), der))
}

/// the pem a certificate or key is written back out as, which is what the tool
/// a config names it by would have printed
pub fn encode(label: &str, der: &[u8]) -> String {
    use base64::Engine as _;
    let body = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in body.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(line));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

#[cfg(test)]
mod tests {
    use super::decode;

    #[test]
    fn reads_a_block_and_ignores_its_line_breaks() {
        let (label, der) = decode("-----BEGIN X-----\naGVsbG8=\n-----END X-----\n").unwrap();
        assert_eq!((label.as_str(), der.as_slice()), ("X", b"hello".as_slice()));
    }

    #[test]
    fn refuses_what_is_not_pem() {
        assert!(decode("nothing here").is_err());
        assert!(decode("-----BEGIN X-----\n!!!!\n-----END X-----").is_err());
        assert!(decode("-----BEGIN X-----\naGVsbG8=").is_err());
    }
}
