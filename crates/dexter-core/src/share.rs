//! building a shareable link to the browser page carrying a config after `#`
//!
//! the format matches `web/fragment.js`: `{"config": ...}` encoded as json,
//! raw-deflated (rfc 1951), and written base64url without padding after `#d=`.
//! because everything sits after `#`, a browser never sends the config to the
//! host serving the page.

use std::io::Write as _;

use base64::Engine as _;
use flate2::Compression;
use flate2::write::DeflateEncoder;
use serde::Serialize;

use crate::config::Config;
use crate::der::Result;
use crate::net;

/// where the static page is published by default
pub const DEFAULT_PAGE: &str = "https://khimaros.github.io/dexter/";
const FRAGMENT_PREFIX: &str = "#d=";

#[derive(Serialize)]
struct Payload<'a> {
    config: &'a str,
}

/// the `#d=...` fragment carrying `config_text`, matching `web/fragment.js`
pub fn fragment(config_text: &str) -> Result<String> {
    let json = serde_json::to_vec(&Payload {
        config: config_text,
    })
    .map_err(|why| format!("share: {why}"))?;
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::best());
    encoder
        .write_all(&json)
        .map_err(|why| format!("share: {why}"))?;
    let deflated = encoder.finish().map_err(|why| format!("share: {why}"))?;
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(deflated);
    Ok(format!("{FRAGMENT_PREFIX}{encoded}"))
}

/// a link to `page` carrying `config_text`, replacing any existing fragment
pub fn link(page: &str, config_text: &str) -> Result<String> {
    if !matches!(net::scheme(page), Some("http" | "https")) {
        return Err(format!("--page must be an http or https url, not {page:?}"));
    }
    let base = page.split('#').next().unwrap_or(page);
    Ok(format!("{base}{}", fragment(config_text)?))
}

/// validate `config_text` and optionally override `[apk] path` and `[apk] sha256`
/// so a local config can be shared with a browser-fetchable url
pub fn with_apk(config_text: &str, url: Option<&str>, sha256: Option<&str>) -> Result<String> {
    Config::load(config_text)?;
    if url.is_none() && sha256.is_none() {
        return Ok(config_text.to_string());
    }
    if let Some(at) = url
        && !matches!(net::scheme(at), Some("http" | "https"))
    {
        return Err(format!(
            "--apk with --share or --qr must be an http or https url, not {at:?}"
        ));
    }
    let mut table: toml::Table =
        toml::from_str(config_text).map_err(|why| format!("config: {why}"))?;
    let apk = table
        .entry("apk")
        .or_insert_with(|| toml::Value::Table(toml::Table::new()))
        .as_table_mut()
        .ok_or("config: [apk] is not a table")?;
    if let Some(at) = url {
        apk.insert("path".to_string(), toml::Value::String(at.to_string()));
    }
    if let Some(digest) = sha256 {
        apk.insert(
            "sha256".to_string(),
            toml::Value::String(digest.to_string()),
        );
    }
    let rendered = toml::to_string(&table).map_err(|why| format!("config: {why}"))?;
    Config::load(&rendered)?;
    Ok(rendered)
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use base64::Engine as _;
    use flate2::read::DeflateDecoder;

    use super::{DEFAULT_PAGE, FRAGMENT_PREFIX, link, with_apk};

    fn decode(made: &str) -> serde_json::Value {
        let fragment = made.split('#').nth(1).unwrap();
        let body = fragment.strip_prefix("d=").unwrap();
        let compressed = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(body)
            .unwrap();
        let mut text = String::new();
        DeflateDecoder::new(compressed.as_slice())
            .read_to_string(&mut text)
            .unwrap();
        serde_json::from_str(&text).unwrap()
    }

    #[test]
    fn a_link_carries_the_config_after_the_hash_and_replaces_old_fragments() {
        let cfg = "[apk]\npath = \"https://example.org/app.apk\"\n";
        let made = link(&format!("{DEFAULT_PAGE}#d=old"), cfg).unwrap();
        assert!(made.starts_with(&format!("{DEFAULT_PAGE}{FRAGMENT_PREFIX}")));
        assert!(!made.contains("old"));
        assert_eq!(decode(&made)["config"], cfg);
    }

    #[test]
    fn page_and_apk_overrides_require_web_urls() {
        let cfg = "[apk]\npath = \"~/apks/*/base.apk\"\n";
        assert!(link("file:///tmp/index.html", cfg).is_err());
        assert!(with_apk(cfg, Some("/local/base.apk"), None).is_err());
        let updated = with_apk(
            cfg,
            Some("https://example.org/a.apk"),
            Some(&"0".repeat(64)),
        )
        .unwrap();
        let parsed = crate::config::Config::load(&updated).unwrap();
        assert_eq!(parsed.apk.path, "https://example.org/a.apk");
        assert_eq!(parsed.apk.sha256, "0".repeat(64));
    }
}
