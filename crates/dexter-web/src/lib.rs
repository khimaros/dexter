//! dexter in the browser, where a config and an apk are read where they are and
//! what comes out never leaves the page
//!
//! wasm has no files and no network of its own, so the page hands over bytes --
//! one picked off disk, or one the page fetched from a url or from a repository's
//! signed metadata -- and takes back base64 for its download links. nothing here
//! reaches outside what it is given, which is also what keeps a cipher built in
//! rather than an `openssl` called by name

use base64::Engine as _;
use serde::Serialize;
use wasm_bindgen::prelude::*;

use dexter_core::config::Config;
use dexter_core::engine::{self, Apk, Dump, Options};
use dexter_core::metadata::Wanted;

/// the template config, so a page may start one from it without a server
#[wasm_bindgen]
pub fn template() -> String {
    dexter_core::TEMPLATE.to_string()
}

/// the http or https url of the signed metadata a config reads, which the page
/// fetches before it asks `plan` what to download. an empty string when the
/// config reads none or names a non-web url
#[wasm_bindgen]
pub fn metadata_url(config_text: &str) -> Result<String, String> {
    let url = Config::load(config_text)?.fetch.metadata;
    Ok(match dexter_core::net::scheme(&url) {
        Some("http" | "https") => url,
        _ => String::new(),
    })
}

/// the http or https url `[apk] path` names, which the page fetches when no
/// file is picked and no metadata is read, as the command line does. an empty
/// string for a path, a glob, or a non-web url, which are out of a page's reach
#[wasm_bindgen]
pub fn apk_url(config_text: &str) -> Result<String, String> {
    let path = Config::load(config_text)?.apk.path;
    Ok(match dexter_core::net::scheme(&path) {
        Some("http" | "https") => path,
        _ => String::new(),
    })
}

/// what the apk to download has to be, according to the config's signed
/// metadata, as json the page hands back to `extract`. an empty string when the
/// config reads no metadata, which is the case for an apk off a disk
#[wasm_bindgen]
pub fn plan(config_text: &str, document: &[u8]) -> Result<String, String> {
    let config = Config::load(config_text)?;
    if config.fetch.metadata.is_empty() {
        return Ok(String::new());
    }
    let wanted = dexter_core::metadata::wanted(document, &config.fetch)?;
    say(&wanted)
}

/// what a run made: the log to show and the files to offer for download
#[derive(Serialize)]
struct Made {
    log: String,
    files: Vec<File>,
}

#[derive(Serialize)]
struct File {
    name: String,
    bytes: String,
    /// whether the file is a private key, which a page may warn about
    secret: bool,
}

/// a qr code of a file's bytes, as an svg the page puts in the document, for a
/// device that has no other way to be given a certificate or a key. the error
/// correction level is the low one, so a code is no bigger than it has to be
#[wasm_bindgen]
pub fn qr(bytes: &[u8]) -> Result<String, String> {
    dexter_core::qr::svg(bytes)
}

/// run an apk through a config. `wanted` is what `plan` said, empty for an apk
/// that came from nowhere near a repository, and `dump` is "certs" or "arrays"
/// to describe an apk a config has yet to be written for
#[wasm_bindgen]
pub fn extract(
    config_text: &str,
    name: &str,
    apk: &[u8],
    wanted: &str,
    dump: Option<String>,
) -> Result<String, String> {
    let config = Config::load(config_text)?;
    let wanted = read(wanted)?;
    engine::accepted(&config, apk, name, wanted.as_ref())?;
    let apk = Apk::read(&config, apk)?;
    let dump = match dump.as_deref().unwrap_or("") {
        "" => None,
        "certs" => Some(Dump::Certs),
        "arrays" => Some(Dump::Arrays),
        other => return Err(format!("dump wants certs or arrays, not {other}")),
    };
    let options = Options {
        dump,
        source: name.to_string(),
        label: String::new(),
        taken: Vec::new(),
    };
    let mut log = String::new();
    let made = match dump {
        Some(what) => {
            engine::dump(&apk, &config, &options, what, &mut |line| {
                record(&mut log, line)
            });
            Vec::new()
        }
        None => engine::run(&config, &apk, &options, &mut |line| record(&mut log, line))?,
    };
    say(&Made {
        log,
        files: made
            .into_iter()
            .map(|file| File {
                name: file.name,
                bytes: base64::engine::general_purpose::STANDARD.encode(&file.bytes),
                secret: file.secret,
            })
            .collect(),
    })
}

fn record(log: &mut String, line: &str) {
    log.push_str(line);
    log.push('\n');
}

/// the json of anything worth handing to a page
fn say<T: Serialize>(made: &T) -> Result<String, String> {
    serde_json::to_string(made).map_err(|why| why.to_string())
}

fn read(text: &str) -> Result<Option<Wanted>, String> {
    if text.is_empty() {
        return Ok(None);
    }
    serde_json::from_str(text)
        .map(Some)
        .map_err(|why| format!("{why}, reading what the metadata said"))
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;

    use super::{apk_url, extract, metadata_url, plan, qr, template};
    use serde_json::Value;

    /// a config that reads the certificates of an apk of our own making, which is
    /// the config a page's first run has too
    const CONFIG: &str = r#"
[certs]
stem = "O"

[certs.root]
self_signed = true
"#;

    /// the json a run answers with, read back to look inside it
    fn value(made: &str) -> Value {
        serde_json::from_str(made).unwrap()
    }

    /// an apk of the certificates this workspace keeps, as the page would hand it
    fn apk() -> Vec<u8> {
        let here =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../dexter-core/tests/fixtures");
        let pems: Vec<String> = ["root.crt", "leaf.crt"]
            .iter()
            .map(|name| std::fs::read_to_string(here.join(name)).unwrap())
            .collect();
        let read: Vec<&str> = pems.iter().map(String::as_str).collect();
        dexter_core::fixture::apk(&read, &[])
    }

    #[test]
    fn a_config_that_reads_no_metadata_plans_nothing() {
        assert_eq!(metadata_url(CONFIG).unwrap(), "");
        assert_eq!(plan(CONFIG, b"{}").unwrap(), "");
        let non_web = "[fetch]\nmetadata = \"javascript:alert(1)\"\nkey = \"k\"\npackage = \"p\"\n";
        assert_eq!(metadata_url(non_web).unwrap(), "");
    }

    #[test]
    fn only_an_apk_path_that_is_a_url_is_one_a_page_can_fetch() {
        let url = "https://example.org/app/base.apk";
        assert_eq!(apk_url(&format!("[apk]\npath = \"{url}\"\n")).unwrap(), url);
        assert_eq!(
            apk_url("[apk]\npath = \"~/apks/*/base.apk\"\n").unwrap(),
            ""
        );
        assert_eq!(
            apk_url("[apk]\npath = \"file:///tmp/base.apk\"\n").unwrap(),
            ""
        );
        assert_eq!(
            apk_url("[apk]\npath = \"ftp://example.org/base.apk\"\n").unwrap(),
            ""
        );
        assert_eq!(
            apk_url(CONFIG).unwrap(),
            "",
            "the template's path is a glob"
        );
    }

    #[test]
    fn an_apk_is_run_as_the_page_handed_it_over() {
        let made = value(&extract(CONFIG, "test.apk", &apk(), "", None).unwrap());
        let log = made["log"].as_str().unwrap();
        assert!(log.contains("signed by"), "{log}");
        let files = made["files"].as_array().unwrap();
        assert_eq!(files.len(), 2, "the authority and the leaf: {log}");
        assert!(
            files
                .iter()
                .all(|each| each["name"].as_str().unwrap().ends_with(".crt"))
        );
    }

    #[test]
    fn an_apk_may_be_described_instead_of_run() {
        let dump = Some("certs".to_string());
        let made = value(&extract(CONFIG, "test.apk", &apk(), "", dump).unwrap());
        let log = made["log"].as_str().unwrap();
        assert!(log.contains("Synthetic Root"), "{log}");
        assert!(
            made["files"].as_array().unwrap().is_empty(),
            "a dump writes nothing"
        );
    }

    #[test]
    fn a_config_the_tool_cannot_act_on_is_refused_before_the_apk_is_read() {
        let why = extract(r#"scan.entry = "[""#, "test.apk", &apk(), "", None)
            .err()
            .unwrap();
        assert!(why.contains("regular expression"), "{why}");
        // a derivation with a step and nothing else said about it is one the tool
        // could not finish
        let half = "[derive]\nstate = 4\n[[derive.steps]]\nupdate = \"add(v, 1)\"\n";
        let why = extract(half, "test.apk", &apk(), "", None).err().unwrap();
        assert!(why.contains("derive"), "{why}");
    }

    #[test]
    fn a_file_can_be_offered_as_a_qr_code() {
        let made = value(&extract(CONFIG, "test.apk", &apk(), "", None).unwrap());
        for one in made["files"].as_array().unwrap() {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(one["bytes"].as_str().unwrap())
                .unwrap();
            let drawn = qr(&bytes).unwrap();
            assert!(drawn.starts_with("<svg "), "{}: {drawn}", one["name"]);
        }
    }

    #[test]
    fn the_template_is_the_config_a_page_starts_from() {
        dexter_core::Config::load(&template()).unwrap();
    }
}
