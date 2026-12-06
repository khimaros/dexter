//! the globs an `[apk] path` is matched by, which is what a cache of downloaded
//! apks is searched with
//!
//! `*` stays inside one directory, `?` is one character, `[abc]` is one of a
//! few, and `**` crosses directories, so a pattern names either one file or the
//! several that a cache of downloaded apks holds.

use std::path::{Path, PathBuf};

/// every file a pattern names, in the order the filesystem gave them
pub fn expand(pattern: &str) -> Vec<PathBuf> {
    let parts: Vec<&str> = pattern
        .split('/')
        .filter(|each| !each.is_empty() && *each != ".")
        .collect();
    let root = if pattern.starts_with('/') {
        PathBuf::from("/")
    } else {
        PathBuf::from(".")
    };
    let mut current = vec![root];
    for (index, part) in parts.iter().enumerate() {
        let last = index + 1 == parts.len();
        let mut next = Vec::new();
        for directory in &current {
            if *part == "**" {
                let mut under = Vec::new();
                walk(directory, last, &mut under);
                next.extend(under);
                continue;
            }
            if !is_glob(part) {
                let named = directory.join(part);
                if last && named.is_file() || !last && named.is_dir() {
                    next.push(named);
                }
                continue;
            }
            let Ok(entries) = std::fs::read_dir(directory) else {
                continue;
            };
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !matches(&name, part) {
                    continue;
                }
                let found = directory.join(&name);
                if last {
                    if found.is_file() {
                        next.push(found);
                    }
                } else if found.is_dir() {
                    next.push(found);
                }
            }
        }
        current = next;
        if current.is_empty() {
            return Vec::new();
        }
    }
    current
}

fn is_glob(part: &str) -> bool {
    part.contains(['*', '?', '['])
}

/// everything under a directory, and the directory itself when it is not the end
/// of the pattern, where only files can be the answer
fn walk(directory: &Path, files: bool, out: &mut Vec<PathBuf>) {
    if !files {
        out.push(directory.to_path_buf());
    }
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk(&path, files, out);
        } else if files {
            out.push(path);
        }
    }
}

/// one name against one pattern part
fn matches(name: &str, part: &str) -> bool {
    let name: Vec<char> = name.chars().collect();
    let part: Vec<char> = part.chars().collect();
    hit(&name, &part)
}

fn hit(name: &[char], part: &[char]) -> bool {
    match part.first() {
        None => name.is_empty(),
        Some('*') => hit(name, &part[1..]) || (!name.is_empty() && hit(&name[1..], part)),
        Some('?') => !name.is_empty() && hit(&name[1..], &part[1..]),
        Some('[') => {
            let Some(end) = part.iter().position(|each| *each == ']') else {
                return !name.is_empty() && name[0] == '[' && hit(&name[1..], &part[1..]);
            };
            let set = &part[1..end];
            if name.is_empty() {
                return false;
            }
            let negated = set.first().is_some_and(|each| *each == '!' || *each == '^');
            let set = if negated { &set[1..] } else { set };
            let inside = ranges(set)
                .iter()
                .any(|(low, high)| *low <= name[0] && name[0] <= *high);
            if inside == negated {
                return false;
            }
            hit(&name[1..], &part[end + 1..])
        }
        Some(one) => !name.is_empty() && name[0] == *one && hit(&name[1..], &part[1..]),
    }
}

/// the pairs of characters a `[a-z3]` names
fn ranges(set: &[char]) -> Vec<(char, char)> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < set.len() {
        let low = set[at];
        if at + 2 < set.len() && set[at + 1] == '-' {
            out.push((low, set[at + 2]));
            at += 3;
        } else {
            out.push((low, low));
            at += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{expand, matches};
    use std::path::PathBuf;

    #[test]
    fn one_name_against_one_pattern() {
        assert!(matches("classes2.dex", "classes*.dex"));
        assert!(matches("classes2.dex", "classes?.dex"));
        assert!(
            !matches("classes.dex", "classes?.dex"),
            "? takes the place of one"
        );
        assert!(!matches("classes22.dex", "classes?.dex"));
        assert!(!matches("AndroidManifest.xml", "classes*.dex"));
        assert!(matches("base.apk", "[ab]*.apk"));
        assert!(!matches("base.apk", "[!ab]*.apk"));
        assert!(matches("base.apk", "base[.]apk"));
        assert!(matches("v9", "v[0-9]"));
    }

    #[test]
    fn a_pattern_that_names_one_file_is_read_straight() {
        let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let fixed = here.join("tests/fixtures/leaf.crt").display().to_string();
        assert_eq!(expand(&fixed), vec![PathBuf::from(&fixed)]);
        let glob = here.join("tests/fixtures/*.crt").display().to_string();
        assert_eq!(expand(&glob).len(), 5, "root, leaf, other, forged and rsa");
    }

    #[test]
    fn a_double_star_crosses_directories() {
        let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let glob = here.join("tests/**/*.key").display().to_string();
        assert_eq!(expand(&glob).len(), 3, "the three keys of the fixtures");
    }

    #[test]
    fn a_pattern_that_matches_nothing_matches_nothing() {
        assert!(expand("/none/at/all/*.apk").is_empty());
    }
}
