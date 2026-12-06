//! the run: read an apk, split its certificates, and write what the config says
//!
//! everything the tools do is here, and nothing they do reaches outside what it
//! is handed: the config, the bytes of an apk, and a place to put what comes
//! out. `log` is where the run narrates itself, and the returned files are the
//! caller's to write, so a command line may chmod a key and a browser may keep
//! it in memory.

use crate::certs::{self, Cert};
use crate::checksum;
use crate::config::Config;
use crate::der::Result;
use crate::keys;
use crate::metadata::{self, Wanted};
use crate::mixer;
use crate::patterns::Pattern;
use crate::scan;

/// what `--dump` asks for instead of a run
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dump {
    Certs,
    Arrays,
}

/// one file the run produced
#[derive(Clone, Debug)]
pub struct Written {
    pub name: String,
    pub bytes: Vec<u8>,
    /// a private key, which the caller keeps unreadable to others
    pub secret: bool,
}

/// what a run is asked for and where it will end up, for the lines only
#[derive(Clone, Debug, Default)]
pub struct Options {
    pub dump: Option<Dump>,
    /// where the apk came from, named for the sake of a message
    pub source: String,
    /// where the files will be written, named for the sake of a message
    pub label: String,
    /// names already claimed in the output directory
    pub taken: Vec<String>,
}

/// refuse bytes that are not the apk this config asked for, whether the config
/// named a digest of its own or pointed at metadata that named one, and refuse
/// an apk the metadata says is signed by someone else
pub fn accepted(
    config: &Config,
    bytes: &[u8],
    source: &str,
    wanted: Option<&Wanted>,
) -> Result<()> {
    checksum::check(bytes, config.apk.sha256.trim(), source)?;
    match wanted {
        Some(wanted) => metadata::check(bytes, wanted),
        None => Ok(()),
    }
}

/// one apk, read once, with its certificates already read out of it
pub struct Apk {
    regions: Vec<Vec<u8>>,
    certs: Vec<Cert>,
    arrays: Vec<Vec<u8>>,
}

impl Apk {
    /// read an apk, which is a zip, and the material its code carries
    pub fn read(config: &Config, bytes: &[u8]) -> Result<Apk> {
        let entry = Pattern::whole(&config.scan.entry)?;
        let regions = crate::apk::regions(bytes, &entry)?;
        let certs = scan::certificates(config, &regions)?;
        let arrays = scan::byte_arrays(config, &regions);
        Ok(Apk {
            regions,
            certs,
            arrays,
        })
    }

    /// the certificates the code carries, in sorted pem order
    pub fn certificates(&self) -> &[Cert] {
        &self.certs
    }

    /// the byte[] literals the code carries
    pub fn arrays(&self) -> &[Vec<u8>] {
        &self.arrays
    }
}

/// describe an apk no config describes yet, so a config can be written for it
pub fn dump(apk: &Apk, config: &Config, options: &Options, what: Dump, log: &mut dyn FnMut(&str)) {
    match what {
        Dump::Certs => {
            log(&format!(
                "{} certificates in {}",
                apk.certs.len(),
                options.source
            ));
            for cert in apk.certificates() {
                log(&format!(
                    "  {}  issuer {}  {}  to {}",
                    cert.subject,
                    cert.issuer,
                    if cert.self_signed() {
                        "self-signed"
                    } else {
                        "issued"
                    },
                    cert.not_after
                ));
            }
        }
        Dump::Arrays => {
            log(&format!(
                "{} byte arrays in {}",
                apk.arrays().len(),
                options.source
            ));
            for (name, filter) in [
                ("source", &config.derive.source),
                ("blob", &config.derive.blob),
            ] {
                let chosen = scan::selected(filter, apk.arrays());
                let sizes: Vec<String> = chosen
                    .iter()
                    .take(40)
                    .map(|each| each.len().to_string())
                    .collect();
                let more = if chosen.len() > 40 { " ..." } else { "" };
                log(&format!(
                    "  {name} filters keep {}: sizes {}{}",
                    chosen.len(),
                    sizes.join(", "),
                    more
                ));
            }
        }
    }
}

/// the configured certificate authority, and the certificates under it
pub fn authority(config: &Config, apk: &Apk, source: &str) -> Result<(Option<Cert>, Vec<Cert>)> {
    let spec = &config.certs.root;
    let others = apk.certs.clone();
    if spec.subject.is_empty() && spec.issuer.is_empty() && !spec.self_signed {
        return Ok((None, others));
    }
    let subject = Pattern::new(&spec.subject)?;
    let issuer = Pattern::new(&spec.issuer)?;
    let roots: Vec<Cert> = apk
        .certificates()
        .iter()
        .filter(|cert| {
            (!spec.self_signed || cert.self_signed())
                && (spec.subject.is_empty() || subject.is_match(cert.subject.as_bytes()))
                && (spec.issuer.is_empty() || issuer.is_match(cert.issuer.as_bytes()))
        })
        .cloned()
        .collect();
    if roots.len() != 1 {
        return Err(format!(
            "expected one authority in {source}, found {}: fix [certs.root] or run with --dump certs",
            roots.len()
        ));
    }
    let root = roots[0].clone();
    Ok((
        Some(root.clone()),
        others
            .into_iter()
            .filter(|each| each.pem != root.pem)
            .collect(),
    ))
}

/// run the whole thing over an apk, returning the files it found
pub fn run(
    config: &Config,
    apk: &Apk,
    options: &Options,
    log: &mut dyn FnMut(&str),
) -> Result<Vec<Written>> {
    let (root, others) = authority(config, apk, &options.source)?;
    let mut written = write_certificates(config, &root, &others, options, log)?;
    let taken: Vec<String> = options
        .taken
        .iter()
        .cloned()
        .chain(written.iter().map(|each| each.name.clone()))
        .collect();
    written.extend(write_keys(
        config,
        apk,
        &taken,
        &options.source,
        &options.label,
        log,
    )?);
    if let Some(root) = &root {
        let expected = config.certs.root.fingerprint.trim();
        if !expected.is_empty() && !same_fingerprint(&root.fingerprint, expected) {
            log(&format!(
                "warning: the authority differs from the one this config expects ({expected})"
            ));
        }
    }
    Ok(written)
}

fn same_fingerprint(found: &str, expected: &str) -> bool {
    let plain = |each: &str| each.replace(':', "").to_ascii_uppercase();
    plain(found) == plain(expected)
}

/// the authority as its configured file, the rest under their own names
fn write_certificates(
    config: &Config,
    root: &Option<Cert>,
    others: &[Cert],
    options: &Options,
    log: &mut dyn FnMut(&str),
) -> Result<Vec<Written>> {
    let mut taken: Vec<String> = options.taken.clone();
    let mut written = Vec::new();
    if let Some(root) = root {
        let name = if config.certs.root.file.is_empty() {
            "ca.crt".to_string()
        } else {
            config.certs.root.file.clone()
        };
        taken.push(name.clone());
        log(&format!("{}{name}:\n{}", options.label, root.describe()));
        written.push(Written {
            name,
            bytes: root.pem.clone().into_bytes(),
            secret: false,
        });
    }
    let mut claimed = taken.clone();
    for cert in others {
        let name = unique(&stem(config, &cert.subject), ".crt", &mut claimed);
        let note = match (root, config.certs.root.verify) {
            (Some(root), true) => match cert.signed_by(root)? {
                Some(true) => ", signed by the authority",
                Some(false) => ", NOT signed by the authority",
                None => ", signature of a kind this tool does not check",
            },
            _ => "",
        };
        log(&format!(
            "{}{name}{note}:\n{}",
            options.label,
            cert.describe()
        ));
        written.push(Written {
            name,
            bytes: cert.pem.clone().into_bytes(),
            secret: false,
        });
    }
    Ok(written)
}

/// the app's private keys, each under the name of the certificate holding the
/// matching public key
fn write_keys(
    config: &Config,
    apk: &Apk,
    taken: &[String],
    source: &str,
    label: &str,
    log: &mut dyn FnMut(&str),
) -> Result<Vec<Written>> {
    let program = mixer::program(&config.derive)?;
    let (sources, blobs) = keys::candidates(config, apk.arrays());
    let mut found = keys::plaintext(config, &apk.regions)?;
    found.extend(keys::derived(
        config,
        &program,
        apk.certificates(),
        &sources,
        &blobs,
        log,
    )?);
    if found.is_empty() {
        log(&format!("no private key in {source}"));
        return Ok(Vec::new());
    }
    // names already claimed, so that a key never stands where a certificate of
    // this run or of the directory already stands
    let mut claimed: Vec<String> = taken.to_vec();
    let mut written = Vec::new();
    for (index, key) in found.iter().enumerate() {
        let holder = certs::public_key_of(key)
            .and_then(|public| apk.certificates().iter().find(|cert| cert.holds(&public)));
        if holder.is_none() && config.keys.require_certificate {
            log(&format!(
                "skipping a private key in {source} no certificate here belongs to"
            ));
            continue;
        }
        let stem = holder
            .map(|cert| stem(config, &cert.subject))
            .unwrap_or_else(|| format!("key-{}", index + 1));
        let name = unique(&stem, ".key", &mut claimed);
        let of = if let Some(cert) = holder {
            format!(
                ", the private key of {stem}.crt, valid to {}",
                cert.not_after
            )
        } else {
            ", valid to unknown".to_string()
        };
        log(&format!("{label}{name}{of}"));
        written.push(Written {
            name,
            bytes: key.clone().into_bytes(),
            secret: true,
        });
    }
    Ok(written)
}

/// a certificate's name, from the distinguished name field the config chooses,
/// lowercased and with anything but letters and digits turned into dashes
pub fn stem(config: &Config, subject: &str) -> String {
    let found = Pattern::new(&format!("{}=([^,]+)", config.certs.stem))
        .ok()
        .and_then(|pattern| {
            pattern
                .captured(subject.as_bytes())
                .map(|each| String::from_utf8_lossy(each).into_owned())
        })
        .unwrap_or_default();
    let mut slug = String::new();
    for ch in found.chars().flat_map(|each| each.to_lowercase()) {
        slug.push(if ch.is_ascii_alphanumeric() { ch } else { '-' });
    }
    let slug = collapse(slug.trim_matches('-'));
    if slug.is_empty() {
        "unknown".to_string()
    } else {
        slug
    }
}

/// a run of dashes is one dash, as the substitution of a whole span of
/// non-alphanumerics leaves one
fn collapse(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars() {
        if ch == '-' && out.ends_with('-') {
            continue;
        }
        out.push(ch);
    }
    out
}

/// a name no other file of this run already claimed
fn unique(stem: &str, suffix: &str, taken: &mut Vec<String>) -> String {
    let mut name = format!("{stem}{suffix}");
    let mut repeat = 2;
    while taken.contains(&name) {
        name = format!("{stem}-{repeat}{suffix}");
        repeat += 1;
    }
    taken.push(name.clone());
    name
}

#[cfg(test)]
mod tests {
    use super::{Apk, Dump, Options, authority, dump, run, stem};
    use crate::config::Config;

    const ROOT: &str = include_str!("../tests/fixtures/root.crt");
    const LEAF: &str = include_str!("../tests/fixtures/leaf.crt");

    /// an apk of our own: code with two certificates escaped into it
    fn synthetic() -> Vec<u8> {
        crate::fixture::apk(&[ROOT, LEAF], &[])
    }

    fn described(root: &str) -> Config {
        Config::load(&format!(
            "[certs]\nstem = \"O\"\n\n[certs.root]\nfile = \"ca.crt\"\nself_signed = true\nsubject = \"{root}\"\n"
        ))
        .unwrap()
    }

    fn heard(
        config: &Config,
        bytes: &[u8],
        options: &Options,
    ) -> (Vec<String>, Result<Vec<super::Written>, String>) {
        let apk = Apk::read(config, bytes).unwrap();
        let mut said = Vec::new();
        let files = run(config, &apk, options, &mut |line| {
            said.push(line.to_string())
        });
        (said, files)
    }

    #[test]
    fn the_stem_of_a_name_is_its_field_slugified() {
        let config = Config::default();
        assert_eq!(
            stem(&config, "C=US, O=Synthetic Phone, CN=Synthetic Leaf"),
            "synthetic-phone"
        );
        assert_eq!(stem(&config, "CN=only"), "unknown");
        assert_eq!(stem(&config, "O=--weird-- name--"), "weird-name");
    }

    #[test]
    fn one_certificate_is_the_authority_or_the_run_refuses() {
        let config = described("Synthetic Authority");
        let apk = Apk::read(&config, &synthetic()).unwrap();
        let (root, others) = authority(&config, &apk, "test.apk").unwrap();
        assert_eq!(
            root.expect("an authority").subject,
            "C=US, O=Synthetic Authority, CN=Synthetic Root"
        );
        assert_eq!(others.len(), 1);
        let none = described("Nobody");
        let apk = Apk::read(&none, &synthetic()).unwrap();
        assert!(authority(&none, &apk, "test.apk").is_err_and(|why| why.contains("found 0")));
    }

    #[test]
    fn a_run_writes_the_authority_and_its_leaf() {
        let config = described("Synthetic Authority");
        let (said, files) = heard(
            &config,
            &synthetic(),
            &Options {
                source: "test.apk".into(),
                ..Default::default()
            },
        );
        let files = files.expect("files");
        let names: Vec<&str> = files.iter().map(|each| each.name.as_str()).collect();
        assert_eq!(names, vec!["ca.crt", "synthetic-phone.crt"]);
        assert!(
            said.iter()
                .any(|line| line.contains("signed by the authority"))
        );
        assert!(
            said.iter()
                .any(|line| line.contains("no private key in test.apk"))
        );
    }

    #[test]
    fn an_unexpected_fingerprint_is_a_warning_and_not_a_failure() {
        let mut config = described("Synthetic Authority");
        config.certs.root.fingerprint = "00:".repeat(31) + "00";
        let (said, files) = heard(
            &config,
            &synthetic(),
            &Options {
                source: "test.apk".into(),
                ..Default::default()
            },
        );
        assert!(files.is_ok());
        assert!(
            said.iter()
                .any(|line| line.contains("differs from the one this config expects"))
        );
    }

    #[test]
    fn a_name_already_claimed_gets_a_number() {
        let config = described("Synthetic Authority");
        let (_, files) = heard(
            &config,
            &synthetic(),
            &Options {
                source: "test.apk".into(),
                taken: vec!["synthetic-phone.crt".to_string()],
                ..Default::default()
            },
        );
        let files = files.expect("files");
        let names: Vec<&str> = files.iter().map(|each| each.name.as_str()).collect();
        assert_eq!(names, vec!["ca.crt", "synthetic-phone-2.crt"]);
    }

    #[test]
    fn a_dump_describes_what_a_config_could_point_at() {
        let config = described("Synthetic Authority");
        let apk = Apk::read(&config, &synthetic()).unwrap();
        let mut said = Vec::new();
        dump(
            &apk,
            &config,
            &Options {
                source: "test.apk".into(),
                ..Default::default()
            },
            Dump::Certs,
            &mut |line| said.push(line.to_string()),
        );
        assert!(said[0].contains("2 certificates in test.apk"));
        assert!(
            said.iter()
                .any(|line| line.contains("O=Synthetic Phone") && line.contains("issued"))
        );
        assert!(said.iter().any(|line| line.contains("self-signed")));
        let mut said = Vec::new();
        dump(
            &apk,
            &config,
            &Options {
                source: "test.apk".into(),
                ..Default::default()
            },
            Dump::Arrays,
            &mut |line| said.push(line.to_string()),
        );
        assert!(said[1].contains("source filters keep 0"));
    }
}
