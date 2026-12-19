//! the url an apk may be read from
//!
//! an apk is a download, and the tool asks for one the way it asks for anything
//! it does not do itself: with a command already on the machine. the browser
//! asks its own way, with `fetch`, and gets the same bytes checked the same way.

use crate::der::Result;

/// whether a name is a url rather than a path or a glob
pub fn is_url(text: &str) -> bool {
    scheme(text).is_some()
}

/// the scheme of a url, of the few an apk is fetched over
pub fn scheme(text: &str) -> Option<&str> {
    for name in ["https", "http", "ftp", "file"] {
        if text.to_ascii_lowercase().starts_with(&format!("{name}://")) {
            return Some(name);
        }
    }
    None
}

/// the bytes behind a url, where a shell exists to ask for them
#[cfg(not(target_arch = "wasm32"))]
pub fn fetch(url: &str) -> Result<Vec<u8>> {
    use std::process::{Command, Stdio};
    if let Some(path) = url
        .strip_prefix("file://")
        .or_else(|| url.strip_prefix("FILE://"))
    {
        return std::fs::read(url_to_path(path)).map_err(|why| format!("{url}: {why}"));
    }
    let mut missing = Vec::new();
    for (program, arguments) in [
        ("curl", vec!["-fsSL", "--"]),
        ("wget", vec!["-q", "-O", "-", "--"]),
    ] {
        if !present(program) {
            missing.push(format!("{program}: not installed"));
            continue;
        }
        match Command::new(program)
            .args(&arguments)
            .arg(url)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
        {
            Ok(done) if done.status.success() => return Ok(done.stdout),
            Ok(done) => {
                let said = String::from_utf8_lossy(&done.stderr).trim().to_string();
                return Err(format!("{url}: {program} said {said}"));
            }
            Err(why) => missing.push(format!("{program}: {why}")),
        }
    }
    Err(format!(
        "{url}: nothing to download it with ({}). install curl, or fetch it yourself and pass the file",
        missing.join("; ")
    ))
}

/// whether a command is here to be asked
#[cfg(not(target_arch = "wasm32"))]
fn present(program: &str) -> bool {
    use std::process::{Command, Stdio};
    Command::new(program)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

/// a file url's path, which a windows drive letter writes as `/c:/...`
#[cfg(not(target_arch = "wasm32"))]
fn url_to_path(path: &str) -> String {
    let decoded = percent(path);
    if let Some(rest) = decoded.strip_prefix('/')
        && rest.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && rest.as_bytes().get(1) == Some(&b':')
    {
        return rest.to_string();
    }
    decoded
}

/// the few escapes a url is written with, which is all a path needs
#[cfg(not(target_arch = "wasm32"))]
fn percent(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%'
            && let Some(pair) = bytes.get(at + 1..at + 3)
            && let Ok(hex) = std::str::from_utf8(pair)
            && let Ok(byte) = u8::from_str_radix(hex, 16)
        {
            out.push(byte);
            at += 3;
            continue;
        }
        out.push(bytes[at]);
        at += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// a url cannot be fetched from here: the browser fetches its own
#[cfg(target_arch = "wasm32")]
pub fn fetch(url: &str) -> Result<Vec<u8>> {
    Err(format!(
        "{url}: a page fetches its own apk, from the same place it was served from or one that allows it"
    ))
}

#[cfg(test)]
mod tests {
    use super::{is_url, scheme};

    #[test]
    fn a_url_is_known_by_its_scheme() {
        assert!(is_url("https://apps.example.org/base.apk"));
        assert!(is_url("HTTP://example.org/a.apk"));
        assert!(is_url("file:///opt/apks/base.apk"));
        assert_eq!(scheme("ftp://example.org/a.apk"), Some("ftp"));
        assert!(!is_url("~/.cache/apks/base.apk"));
        assert!(!is_url("./base.apk"));
        assert!(!is_url("https:/missing-a-slash"));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn a_file_url_is_read_like_a_file() {
        let here = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/leaf.crt");
        let made = super::fetch(&format!("file://{here}")).unwrap();
        assert!(String::from_utf8_lossy(&made).contains("BEGIN CERTIFICATE"));
        assert!(super::fetch("https://no.such.host.invalid/a.apk").is_err());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn reads_a_file_urls_path_without_panicking() {
        assert_eq!(super::url_to_path("/c:/apks/base.apk"), "c:/apks/base.apk");
        let utf8 = String::from_utf8(vec![b'%', 0xc3, 0xa9]).unwrap();
        assert_eq!(super::percent(&utf8), utf8);
    }
}
