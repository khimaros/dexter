//! the config, which holds everything that differs between apps
//!
//! a config is read over the defaults of `template.toml`, and checked before
//! anything acts on it, so that a setting the tool cannot use is refused by
//! name. `configs/template.toml` is included in the library so that the browser
//! has the same documentation as the checkout, and so a test can hold it to the
//! defaults it stands for.

use serde::{Deserialize, Serialize};

use crate::der::Result;
use crate::mixer;
use crate::patterns::Pattern;

/// every setting, with the default the tool assumes when a config says nothing
pub const TEMPLATE: &str = include_str!("../../../configs/template.toml");

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Config {
    pub apk: Apk,
    pub fetch: Fetch,
    pub scan: Scan,
    pub certs: Certs,
    pub keys: Keys,
    pub derive: Derive,
    pub output: Output,
}

/// where an apk comes from when it is not already on disk, and what says it is
/// the apk it claims to be. a checksum from the config is worth something, but
/// signed metadata is worth more: it names the apk's digest and the digests of
/// the certificate the apk is signed with, and it is checked before the apk is
/// read at all
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Fetch {
    /// the url of a metadata document signed with a signify ed25519 key
    pub metadata: String,
    /// the signify key, base64, as a repository publishes it
    pub key: String,
    /// which package of the document to read
    pub package: String,
    /// which version code of it, empty for the newest
    pub version: String,
    /// which apk of that version, empty for the first, which is the base apk
    pub apk: String,
    /// where the apk itself is downloaded from
    pub url: String,
}

/// where an apk of a repository's packages lives, which is the shape every
/// repository that publishes signed metadata has settled on
pub const DEFAULT_APK_URL: &str = "{repo}/packages/{package}/{version}/{apk}";

impl Default for Fetch {
    fn default() -> Fetch {
        Fetch {
            metadata: String::new(),
            key: String::new(),
            package: String::new(),
            version: String::new(),
            apk: String::new(),
            url: DEFAULT_APK_URL.to_string(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Output {
    /// where to write, unless --out says otherwise
    pub dir: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Apk {
    /// a glob the apk is found by when --apk does not say, or a url it is
    /// downloaded from
    pub path: String,
    /// whether a glob on version code directories picks the newest
    pub newest: bool,
    /// what the apk's sha-256 has to be, for an apk read from a url or a cache
    /// someone else filled. signed metadata is worth more than this, and comes
    /// from [fetch]
    pub sha256: String,
}

impl Default for Apk {
    fn default() -> Apk {
        Apk {
            path: String::new(),
            newest: true,
            sha256: String::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Scan {
    /// which entries of the apk are code
    pub entry: String,
    /// a pem certificate as a dex string pool keeps it
    pub certificate: String,
    /// the escape to undo for the sake of a certificate
    pub certificate_unescape: String,
    /// what a private key looks like once it is in front of the tool
    pub private_key: String,
    /// the header a dex puts in front of a byte[] literal
    pub array_header: String,
    /// how the length after that header is stored
    pub array_size: Size,
    /// the shortest literal worth looking at
    pub array_minimum: usize,
}

impl Default for Scan {
    fn default() -> Scan {
        Scan {
            entry: r"classes\d*\.dex".to_string(),
            certificate:
                r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s\\n]+?-----END CERTIFICATE-----"
                    .to_string(),
            // two characters, a backslash and an n, as a string pool writes them
            certificate_unescape: "\\n".to_string(),
            private_key: r"-----BEGIN PRIVATE KEY-----.*?-----END PRIVATE KEY-----".to_string(),
            array_header: "\0\x03\x01\0".to_string(),
            array_size: Size::U32Le,
            array_minimum: 16,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Size {
    U16Le,
    #[default]
    U32Le,
    U32Be,
    U16Be,
}

impl Size {
    /// read a length the way the config says lengths are stored
    pub fn read(self, bytes: &[u8]) -> Option<usize> {
        let value: u32 = match self {
            Size::U16Le => u16::from_le_bytes(bytes.get(..2)?.try_into().unwrap()) as u32,
            Size::U16Be => u16::from_be_bytes(bytes.get(..2)?.try_into().unwrap()) as u32,
            Size::U32Le => u32::from_le_bytes(bytes.get(..4)?.try_into().unwrap()),
            Size::U32Be => u32::from_be_bytes(bytes.get(..4)?.try_into().unwrap()),
        };
        Some(value as usize)
    }

    pub fn width(self) -> usize {
        match self {
            Size::U16Le | Size::U16Be => 2,
            Size::U32Le | Size::U32Be => 4,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Certs {
    /// the distinguished name field a certificate is named for
    pub stem: String,
    pub root: Root,
}

impl Default for Certs {
    fn default() -> Certs {
        Certs {
            stem: "O".to_string(),
            root: Root::default(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Root {
    /// the file the authority is written as
    pub file: String,
    pub self_signed: bool,
    pub subject: String,
    pub issuer: String,
    /// checked, but not to find it: a different authority is a warning
    pub fingerprint: String,
    /// ask whether each other certificate verifies against it
    pub verify: bool,
}

impl Default for Root {
    fn default() -> Root {
        Root {
            file: "ca.crt".to_string(),
            self_signed: false,
            subject: String::new(),
            issuer: String::new(),
            fingerprint: String::new(),
            verify: true,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Keys {
    /// a key no certificate here belongs to is kept only when this is false
    pub require_certificate: bool,
    /// look for a private key in the clear
    pub plaintext: bool,
}

impl Default for Keys {
    fn default() -> Keys {
        Keys {
            require_certificate: true,
            plaintext: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Derive {
    /// the state the mixer rewrites, in bytes
    pub state: usize,
    /// "zero", "source", or that many bytes as hex
    pub seed: String,
    pub vary: Vary,
    pub certificates: Which,
    /// the state range holding the cipher key
    pub key_slice: Vec<usize>,
    /// the state range holding the iv
    pub iv_slice: Vec<usize>,
    /// the cipher that protects a key, as a command or a built-in one
    pub decrypt: Vec<String>,
    pub source: Filter,
    pub blob: Filter,
    pub steps: Vec<Step>,
}

impl Default for Derive {
    fn default() -> Derive {
        Derive {
            state: 0,
            seed: "zero".to_string(),
            vary: Vary::None,
            certificates: Which::All,
            key_slice: Vec::new(),
            iv_slice: Vec::new(),
            decrypt: Vec::new(),
            source: Filter::default(),
            blob: Filter::default(),
            steps: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Vary {
    #[default]
    None,
    Cert,
    CertPair,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Which {
    #[default]
    All,
    Leaf,
    Root,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Filter {
    pub from: Origin,
    pub minimum: usize,
    pub maximum: usize,
    pub multiple: usize,
}

impl Default for Filter {
    fn default() -> Filter {
        Filter {
            from: Origin::Arrays,
            minimum: 0,
            maximum: 0,
            multiple: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
    #[default]
    Arrays,
    None,
}

/// one step of a derivation
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Step {
    pub input: Input,
    pub rounds: usize,
    pub order: Order,
    pub update: String,
}

impl Default for Step {
    fn default() -> Step {
        Step {
            input: Input::Kind(Kind::None),
            rounds: 1,
            order: Order::Byte,
            update: String::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(untagged)]
pub enum Input {
    Kind(Kind),
    Text { text: String },
    Bytes { bytes: String },
}

impl Default for Input {
    fn default() -> Input {
        Input::Kind(Kind::None)
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    #[default]
    None,
    Certs,
    State,
    Source,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Order {
    /// mix one input byte over the whole state before the next
    #[default]
    Byte,
    /// hold one state byte and work through the input
    State,
}

impl Config {
    /// read a config over the defaults, and refuse one the tool cannot act on
    pub fn load(text: &str) -> Result<Config> {
        let config: Config = toml::from_str(text).map_err(|why| format!("config: {why}"))?;
        config.check()?;
        Ok(config)
    }

    fn pattern(&self, where_: &str, text: &str, whole: bool) -> Result<()> {
        let compiled = if whole {
            Pattern::whole(text)
        } else {
            Pattern::new(text)
        };
        compiled
            .map(|_| ())
            .map_err(|why| format!("config: {where_} is not a regular expression: {why}"))
    }

    /// fail on a config the rest of the tool could not act on
    pub fn check(&self) -> Result<()> {
        self.pattern("scan.entry", &self.scan.entry, true)?;
        self.pattern("scan.certificate", &self.scan.certificate, false)?;
        self.pattern("scan.private_key", &self.scan.private_key, false)?;
        self.pattern("certs.stem", &self.certs.stem, false)?;
        self.pattern("certs.root.subject", &self.certs.root.subject, false)?;
        self.pattern("certs.root.issuer", &self.certs.root.issuer, false)?;
        if !self.certs.root.file.is_empty() && !safe_name(&self.certs.root.file) {
            return Err(format!(
                "config: certs.root.file must be a filename, not {:?}",
                self.certs.root.file
            ));
        }
        mixer::program(&self.derive)?;
        mixer::selections(self.derive.vary, &[])?;
        self.check_fetch()?;
        if !self.derive.steps.is_empty() {
            self.check_key()?;
        }
        Ok(())
    }

    /// metadata that is not signed is not metadata, and neither is a key with
    /// nothing to look up in the document it opens
    fn check_fetch(&self) -> Result<()> {
        let fetch = &self.fetch;
        if fetch.metadata.is_empty() {
            return Ok(());
        }
        if fetch.key.is_empty() {
            return Err(
                "config: fetch.metadata is signed, so fetch.key must say which key signs it"
                    .to_string(),
            );
        }
        if fetch.package.is_empty() {
            return Err("config: fetch.package must say which package to read".to_string());
        }
        Ok(())
    }

    /// a derivation that could not be turned into a cipher key is a mistake
    fn check_key(&self) -> Result<()> {
        let derive = &self.derive;
        if derive.state < 1 {
            return Err("config: derive.state must be the state size in bytes".to_string());
        }
        if derive.key_slice.len() != 2 {
            return Err(
                "config: derive.key_slice must be the [from, to] state range holding the key"
                    .to_string(),
            );
        }
        if derive.decrypt.is_empty() {
            return Err(
                "config: derive.decrypt must name the cipher that unlocks a blob, either a \
                 built-in such as \"aes-256-cbc\" or a command such as \
                 [\"openssl\", \"enc\", \"-aes-256-cbc\", \"-d\", \"-K\", \"{key}\", \"-iv\", \
                 \"{iv}\"]"
                    .to_string(),
            );
        }
        for name in ["key", "iv"] {
            let span = if name == "key" {
                &derive.key_slice
            } else {
                &derive.iv_slice
            };
            let wanted = format!("{{{name}}}");
            let used = derive.decrypt.iter().any(|part| part.contains(&wanted));
            if !span.is_empty() && span.len() != 2 {
                return Err(format!(
                    "config: derive.{name}_slice must be a [from, to] state range or empty"
                ));
            }
            if span.len() == 2 && span[0] > span[1] {
                return Err(format!("config: derive.{name}_slice starts after it ends"));
            }
            if let Some(to) = span.get(1)
                && *to > derive.state
            {
                return Err(format!(
                    "config: derive.{name}_slice runs past derive.state"
                ));
            }
            if span.is_empty() && used {
                return Err(format!(
                    "config: derive.decrypt uses {wanted} but derive.{name}_slice is empty"
                ));
            }
        }
        Ok(())
    }
}

/// a single filename inside the output directory, with no path traversal
fn safe_name(name: &str) -> bool {
    let mut parts = std::path::Path::new(name).components();
    matches!(parts.next(), Some(std::path::Component::Normal(_)))
        && parts.next().is_none()
        && !name.contains(['/', '\\'])
}

#[cfg(test)]
mod tests {
    use super::{Config, Size, TEMPLATE};

    #[test]
    fn the_defaults_are_the_ones_the_template_documents() {
        let defaults = toml::Value::try_from(Config::default()).unwrap();
        let template: toml::Value = toml::from_str(TEMPLATE).unwrap();
        let merged = merge(defaults, &template);
        assert_eq!(merged, template, "template.toml does not say every default");
    }

    fn merge(mut base: toml::Value, over: &toml::Value) -> toml::Value {
        match (base.as_table_mut(), over.as_table()) {
            (Some(table), Some(over)) => {
                for (name, value) in over {
                    let merged = match table.remove(name) {
                        Some(existing) => merge(existing, value),
                        None => value.clone(),
                    };
                    table.insert(name.clone(), merged);
                }
                base
            }
            _ => over.clone(),
        }
    }

    #[test]
    fn a_config_is_read_over_the_defaults() {
        let config = Config::load("[derive]\nstate = 32\n").unwrap();
        assert_eq!(config.derive.state, 32);
        assert_eq!(config.scan.array_minimum, 16);
        assert!(config.keys.require_certificate);
        assert_eq!(config.apk.sha256, "");
    }

    #[test]
    fn a_config_the_tool_cannot_act_on_is_refused_by_name() {
        assert!(
            Config::load("[certs]\nstem = \"(\"\n")
                .is_err_and(|why| why.contains("certs.stem is not a regular expression"))
        );
        assert!(
            Config::load(
                "[derive]\nstate = 32\nkey_slice = [0, 16]\n[[derive.steps]]\nupdate = \"v\"\n"
            )
            .is_err_and(|why| why.contains("derive.decrypt"))
        );
        assert!(Config::load(
            "[derive]\nstate = 8\nkey_slice = [0, 16]\niv_slice = [16, 32]\ndecrypt = [\"aes-128-cbc\"]\n\
             [[derive.steps]]\nupdate = \"v\"\n"
        )
        .is_err_and(|why| why.contains("runs past derive.state")));
        assert!(
            Config::load(
                "[derive]\nstate = 32\nkey_slice = [16, 0]\ndecrypt = [\"aes-128-cbc\"]\n\
             [[derive.steps]]\nupdate = \"v\"\n"
            )
            .is_err_and(|why| why.contains("derive.key_slice"))
        );
        assert!(Config::load("[certs.root]\nfile = \"../escape.crt\"\n").is_err());
        assert!(Config::load("[derive]\ncertificates = \"middle\"\n").is_err());
    }

    #[test]
    fn lengths_are_read_as_the_config_says() {
        assert_eq!(Size::U32Le.read(&[4, 0, 0, 0]), Some(4));
        assert_eq!(Size::U32Be.read(&[0, 0, 0, 4]), Some(4));
        assert_eq!(Size::U16Le.read(&[4, 0]), Some(4));
        assert_eq!(Size::U16Be.read(&[0, 4]), Some(4));
        assert_eq!(Size::U32Le.read(&[4, 0]), None);
    }
}
