//! finding the private keys an apk holds, in the clear or locked

use std::collections::BTreeSet;

use crate::certs::Cert;
use crate::cipher::Cipher;
use crate::config::{Config, Filter};
use crate::der::Result;
use crate::mixer::{self, Program};
use crate::patterns::Pattern;
use crate::scan;

/// the private keys an app did not bother to encrypt
pub fn plaintext(config: &Config, regions: &[Vec<u8>]) -> Result<BTreeSet<String>> {
    if !config.keys.plaintext {
        return Ok(BTreeSet::new());
    }
    let pattern = Pattern::across_lines(&config.scan.private_key)?;
    Ok(regions
        .iter()
        .flat_map(|region| pattern.found(region).collect::<Vec<_>>())
        .map(|block| scan::unescape(config, block) + "\n")
        .collect())
}

/// whatever the app's encrypted blobs hold, for every stream the app could have
/// mixed: each candidate source array and each certificate selection
pub fn derived(
    config: &Config,
    program: &Program,
    certs: &[Cert],
    sources: &[Vec<u8>],
    blobs: &[Vec<u8>],
    log: &mut dyn FnMut(&str),
) -> Result<BTreeSet<String>> {
    if config.derive.steps.is_empty() {
        return Ok(BTreeSet::new());
    }
    let cipher = Cipher::named(&config.derive.decrypt)?;
    let pattern = Pattern::across_lines(&config.scan.private_key)?;
    let key_slice = span(&config.derive.key_slice);
    let iv_slice = span(&config.derive.iv_slice);
    let feeding = feeding(config, certs);
    let mixed: Vec<&[u8]> = feeding.iter().map(|pem| pem.as_bytes()).collect();
    let picks = mixer::selections(config.derive.vary, &mixed)?;
    log(&format!(
        "{} source arrays x {} certificate selections x {} blobs",
        sources.len(),
        picks.len(),
        blobs.len()
    ));
    let mut found = BTreeSet::new();
    for source in sources {
        for picked in &picks {
            let state = program.state_of(picked, source)?;
            let key = mixer::to_hex(slice(&state, key_slice));
            let iv = mixer::to_hex(slice(&state, iv_slice));
            for blob in blobs {
                if let Some(key) = pattern.first(&cipher.open(&key, &iv, blob)?) {
                    found.insert(String::from_utf8_lossy(key).into_owned() + "\n");
                }
            }
        }
    }
    Ok(found)
}

/// the certificates an app mixes its key stream from
fn feeding(config: &Config, certs: &[Cert]) -> Vec<String> {
    use crate::config::Which;
    certs
        .iter()
        .filter(|cert| match config.derive.certificates {
            Which::All => true,
            Which::Leaf => !cert.self_signed(),
            Which::Root => cert.self_signed(),
        })
        .map(|cert| cert.pem.clone())
        .collect()
}

fn span(slice: &[usize]) -> (usize, usize) {
    (
        slice.first().copied().unwrap_or(0),
        slice.get(1).copied().unwrap_or(0),
    )
}

fn slice(state: &[u8], (from, to): (usize, usize)) -> &[u8] {
    state.get(from..to).unwrap_or(&[])
}

/// the byte arrays a step may be keyed from, and the ones that could be a key
pub fn candidates(config: &Config, arrays: &[Vec<u8>]) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    (
        scan::selected(&config.derive.source as &Filter, arrays),
        scan::selected(&config.derive.blob as &Filter, arrays),
    )
}

#[cfg(test)]
mod tests {
    use super::{derived, plaintext};
    use crate::certs::Cert;
    use crate::config::Config;
    use crate::fixture::seal;
    use crate::mixer;

    // the synthetic app's mixer: rotate a byte left, add a constant, fold in the
    // source byte at the state's own index and the input byte
    const MIXER: &str = r#"
[derive]
state = 32
vary = "cert_pair"
key_slice = [0, 16]
iv_slice = [16, 32]
decrypt = ["aes-128-cbc"]

[[derive.steps]]
input = "certs"
update = "add(rotl(v, 3), 17) ^ S(j) ^ D(i)"
"#;

    const LEAF: &str = include_str!("../tests/fixtures/leaf.crt");
    const LEAF_KEY: &str = include_str!("../tests/fixtures/leaf.key");
    const ROOT: &str = include_str!("../tests/fixtures/root.crt");

    #[test]
    fn a_key_in_the_clear_is_found_and_one_locked_is_not() {
        let hidden = format!("junk{}junk", LEAF_KEY.replace('\n', "\\n"));
        let found = plaintext(
            &Config::load("[keys]\nplaintext = true\n").unwrap(),
            &[hidden.as_bytes().to_vec()],
        )
        .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found.iter().next().unwrap(), LEAF_KEY);
        assert!(
            plaintext(&Config::load("").unwrap(), &[hidden.as_bytes().to_vec()])
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_locked_key_is_found_by_replaying_the_app_derivation() {
        let config = Config::load(MIXER).unwrap();
        let program = mixer::program(&config.derive).unwrap();
        let (root, leaf) = (Cert::read(ROOT).unwrap(), Cert::read(LEAF).unwrap());
        let certs = [root, leaf];
        let source: Vec<u8> = (1..=32).collect();
        let pem: Vec<&[u8]> = vec![LEAF.as_bytes(), ROOT.as_bytes()];
        // the app mixed from its certificates in one order, and the tool has to
        // find it: the reverse of the order the certificates are read in
        let mixed = program.state_of(&pem, &source).unwrap();
        let blob = seal(&mixed[..16], &mixed[16..], LEAF_KEY.as_bytes());
        let found = derived(
            &config,
            &program,
            &certs,
            std::slice::from_ref(&source),
            &[blob],
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found.iter().next().unwrap(), LEAF_KEY);
    }

    #[test]
    fn a_blob_of_the_same_shape_made_with_another_stream_finds_nothing() {
        let config = Config::load(MIXER).unwrap();
        let program = mixer::program(&config.derive).unwrap();
        let certs = [Cert::read(ROOT).unwrap()];
        let source: Vec<u8> = (1..=32).collect();
        let other = program.state_of(&[ROOT.as_bytes()], &[7u8; 32]).unwrap();
        let blob = seal(&other[..16], &other[16..], LEAF_KEY.as_bytes());
        assert!(
            derived(&config, &program, &certs, &[source], &[blob], &mut |_| {})
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_run_says_how_much_it_is_about_to_try() {
        let config = Config::load(MIXER).unwrap();
        let program = mixer::program(&config.derive).unwrap();
        let mut said = Vec::new();
        derived(
            &config,
            &program,
            &[],
            &[vec![0u8; 32]],
            &[vec![0u8; 32]],
            &mut |line| said.push(line.to_string()),
        )
        .unwrap();
        // no certificates to vary over, and "cert_pair" of nothing is no pairs at all
        assert_eq!(
            said,
            vec!["1 source arrays x 0 certificate selections x 1 blobs"]
        );
    }
}
