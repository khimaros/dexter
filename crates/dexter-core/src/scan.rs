//! finding the material an apk carries: certificates and byte[] literals

use std::collections::BTreeSet;

use crate::certs::Cert;
use crate::config::Config;
use crate::der::Result;
use crate::patterns::Pattern;

/// every pem certificate in the apk's code, in sorted pem order, which is the
/// order a config's `vary = "none"` mixes them in
pub fn certificates(config: &Config, regions: &[Vec<u8>]) -> Result<Vec<Cert>> {
    let pattern = Pattern::new(&config.scan.certificate)?;
    let mut found = BTreeSet::new();
    for region in regions {
        for block in pattern.found(region) {
            found.insert(unescape(config, block) + "\n");
        }
    }
    found.iter().map(|pem| Cert::read(pem)).collect()
}

/// a pem as its app kept it, with its line breaks put back
pub fn unescape(config: &Config, block: &[u8]) -> String {
    let escape = config.scan.certificate_unescape.as_bytes();
    if escape.is_empty() {
        return String::from_utf8_lossy(block).into_owned();
    }
    let mut out = Vec::new();
    let mut at = 0;
    while at < block.len() {
        if block[at..].starts_with(escape) {
            out.push(b'\n');
            at += escape.len();
            continue;
        }
        out.push(block[at]);
        at += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// every byte[] literal in the apk's code. the header also matches inside other
/// literals, which the length filters of a config usually rule out
pub fn byte_arrays(config: &Config, regions: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let header = match Pattern::new(&regex::escape(&config.scan.array_header)) {
        Ok(pattern) => pattern,
        Err(_) => return Vec::new(),
    };
    let width = config.scan.array_size.width();
    let smallest = config.scan.array_minimum;
    let mut found: Vec<Vec<u8>> = Vec::new();
    for region in regions {
        for (_, after) in header.positions(region) {
            let Some(length) = config.scan.array_size.read(&region[after..]) else {
                continue;
            };
            let start = after + width;
            if length < smallest || start + length > region.len() {
                continue;
            }
            let literal = region[start..start + length].to_vec();
            if !found.contains(&literal) {
                found.push(literal);
            }
        }
    }
    found
}

/// the byte arrays a derive step may be keyed from, or the blobs it may unlock
pub fn selected(spec: &crate::config::Filter, arrays: &[Vec<u8>]) -> Vec<Vec<u8>> {
    use crate::config::Origin;
    if spec.from == Origin::None {
        return vec![Vec::new()];
    }
    let mut chosen: Vec<Vec<u8>> = arrays
        .iter()
        .filter(|array| {
            array.len() >= spec.minimum
                && (spec.maximum == 0 || array.len() <= spec.maximum)
                && (spec.multiple == 0 || array.len() % spec.multiple == 0)
        })
        .cloned()
        .collect();
    chosen.sort_by_key(|array| array.len());
    chosen
}

#[cfg(test)]
mod tests {
    use super::{byte_arrays, certificates, selected, unescape};
    use crate::config::{Config, Filter, Origin};

    /// the header a dex puts in front of a byte[] literal, then the bytes
    fn literal(bytes: &[u8]) -> Vec<u8> {
        let mut out = b"\0\x03\x01\0".to_vec();
        out.extend((bytes.len() as u32).to_le_bytes());
        out.extend(bytes);
        out
    }

    #[test]
    fn byte_arrays_are_found_by_their_header_and_kept_once() {
        let config = Config::default();
        let mut region = vec![0u8; 13];
        region.extend(literal(b"a blob of a key, sixteen or more"));
        region.extend(literal(b"and another literal of some other"));
        region.extend(literal(b"a blob of a key, sixteen or more"));
        let found = byte_arrays(&config, &[region]);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0], b"a blob of a key, sixteen or more".to_vec());
    }

    #[test]
    fn a_literal_cut_short_by_the_end_of_the_code_is_not_a_literal() {
        let config = Config::default();
        let mut region = literal(b"1234567890123456");
        region.truncate(region.len() - 4);
        assert!(byte_arrays(&config, &[region]).is_empty());
    }

    #[test]
    fn line_breaks_are_put_back_as_the_config_names_the_escape() {
        let config = Config::default();
        assert_eq!(unescape(&config, b"ab\\ncd"), "ab\ncd");
    }

    #[test]
    fn a_certificate_is_read_out_of_code_that_hides_it() {
        let pem = include_str!("../tests/fixtures/leaf.crt").replace('\n', "\\n");
        let config = Config::default();
        let region = [b"junk".to_vec(), pem.as_bytes().to_vec()].concat();
        let found = certificates(&config, &[region]).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].subject,
            "C=US, O=Synthetic Phone, CN=Synthetic Leaf"
        );
    }

    #[test]
    fn filters_keep_by_size_and_multiple() {
        let arrays = vec![vec![0u8; 8], vec![0u8; 48], vec![0u8; 50], vec![0u8; 64]];
        let filter = Filter {
            from: Origin::Arrays,
            minimum: 48,
            maximum: 0,
            multiple: 16,
        };
        let kept: Vec<usize> = selected(&filter, &arrays)
            .iter()
            .map(|each| each.len())
            .collect();
        assert_eq!(kept, vec![48, 64]);
        let none = Filter {
            from: Origin::None,
            minimum: 0,
            maximum: 0,
            multiple: 0,
        };
        assert_eq!(selected(&none, &arrays).len(), 1);
    }
}
