//! the regular expressions a config writes, compiled the way the tool means them
//!
//! the patterns are the config's own text, over the bytes of a dex, and each
//! carries the assumption the tool makes about it: an entry name matches whole,
//! and a private key is looked for across line breaks.

use crate::der::Result;
use regex::bytes::Regex;

/// a pattern, ready to run over the bytes of an apk
#[derive(Clone, Debug)]
pub struct Pattern {
    text: String,
    regex: Regex,
}

impl Pattern {
    /// compile a pattern as it is written
    pub fn new(text: &str) -> Result<Pattern> {
        Ok(Pattern {
            text: text.to_string(),
            regex: compile(text, false)?,
        })
    }

    /// compile a pattern that must match a whole string, as an entry name does
    pub fn whole(text: &str) -> Result<Pattern> {
        Ok(Pattern {
            text: text.to_string(),
            regex: compile(&format!("(?:\\A)(?:{text})\\z"), false)?,
        })
    }

    /// compile a pattern whose `.` crosses line breaks, as a private key does
    pub fn across_lines(text: &str) -> Result<Pattern> {
        Ok(Pattern {
            text: text.to_string(),
            regex: compile(text, true)?,
        })
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn is_match(&self, bytes: &[u8]) -> bool {
        self.regex.is_match(bytes)
    }

    /// where every non-overlapping match begins and ends, in the order they are found
    pub fn positions<'a>(&'a self, bytes: &'a [u8]) -> impl Iterator<Item = (usize, usize)> + 'a {
        self.regex
            .find_iter(bytes)
            .map(|each| (each.start(), each.end()))
    }

    /// every non-overlapping match, in the order they are found
    pub fn found<'a>(&self, bytes: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
        self.regex.find_iter(bytes).map(|each| each.as_bytes())
    }

    /// the first match, if there is one
    pub fn first<'a>(&self, bytes: &'a [u8]) -> Option<&'a [u8]> {
        self.regex.find(bytes).map(|each| each.as_bytes())
    }

    /// the first match of the pattern's first group, which is how a config reads
    /// a distinguished name field out of a subject
    pub fn captured<'a>(&self, bytes: &'a [u8]) -> Option<&'a [u8]> {
        self.regex
            .captures(bytes)
            .and_then(|each| each.get(1))
            .map(|each| each.as_bytes())
    }
}

fn compile(text: &str, across_lines: bool) -> Result<Regex> {
    let text = if across_lines {
        format!("(?s){text}")
    } else {
        text.to_string()
    };
    Regex::new(&text).map_err(|why| format!("config: {text} is not a regular expression: {why}"))
}

#[cfg(test)]
mod tests {
    use super::Pattern;

    #[test]
    fn an_entry_name_matches_whole() {
        let entry = Pattern::whole(r"classes\d*\.dex").unwrap();
        assert!(entry.is_match(b"classes.dex"));
        assert!(entry.is_match(b"classes12.dex"));
        assert!(!entry.is_match(b"axclasses.dex"));
        assert!(!entry.is_match(b"classes.dexx"));
        // an alternation still has to cover the whole name
        let either = Pattern::whole("a|b").unwrap();
        assert!(either.is_match(b"a"));
        assert!(!either.is_match(b"ab"));
    }

    #[test]
    fn a_key_is_looked_across_line_breaks() {
        let key = Pattern::across_lines(r"-----BEGIN .*?-----END").unwrap();
        assert!(key.first(b"-----BEGIN X\nPRIVATE\n-----END").is_some());
        let plain = Pattern::new(r"a.b").unwrap();
        assert!(plain.first(b"a\nb").is_none());
    }

    #[test]
    fn bytes_are_found_in_order() {
        let pattern = Pattern::new(r"[0-9]+").unwrap();
        let found: Vec<&[u8]> = pattern.found(b"12 ab 3").collect();
        assert_eq!(found, vec![b"12".as_slice(), b"3".as_slice()]);
    }
}
