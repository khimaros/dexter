//! sorting by what a name says, not by its characters, so that a version code
//! directory sorts by its value

/// a name with every run of digits padded out, which sorts the way a person
/// reads it: `176663454` before `200000000`, and `2` before `10`
pub fn key(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut digits = String::new();
    for ch in text.chars() {
        if ch.is_ascii_digit() {
            digits.push(ch);
            continue;
        }
        flush(&mut out, &mut digits);
        out.push(ch);
    }
    flush(&mut out, &mut digits);
    out
}

fn flush(out: &mut String, digits: &mut String) {
    if digits.is_empty() {
        return;
    }
    let trimmed = digits.trim_start_matches('0');
    // the length first, so that 10 sorts after 9 however long either of them is
    out.push_str(&format!("{:03}", trimmed.len()));
    out.push_str(trimmed);
    digits.clear();
}

#[cfg(test)]
mod tests {
    use super::key;

    #[test]
    fn numbers_sort_as_numbers_and_words_as_words() {
        let mut names = vec!["v10", "v9", "v1"];
        names.sort_by_key(|each| key(each));
        assert_eq!(names, vec!["v1", "v9", "v10"]);
        let mut codes = vec!["200000000", "9999999", "176663454"];
        codes.sort_by_key(|each| key(each));
        assert_eq!(codes, vec!["9999999", "176663454", "200000000"]);
    }

    #[test]
    fn leading_zeroes_do_not_make_a_number_bigger() {
        assert!(key("0012") < key("13"));
    }
}
