//! the subset of der this tool reads and writes: a tag, a length, a value
//!
//! an x509 certificate is one der sequence, and everything the tool wants out
//! of it is somewhere inside: the names, the validity, the subject public key
//! and the bytes a signature covers. those are read here rather than by a
//! general parser, since a certificate of a shape this file cannot walk is a
//! certificate whose parts are named and refused, not silently misread.

/// an error names what was expected and where
pub type Error = String;
pub type Result<T> = std::result::Result<T, Error>;

/// one tag, length and value, the whole element and the offset the next one
/// starts at, both counted from the start of the slice it was read from
#[derive(Clone, Copy, Debug)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub value: &'a [u8],
    pub raw: &'a [u8],
    pub next: usize,
}

/// read the element at an offset
pub fn read(der: &[u8], at: usize) -> Result<Tlv<'_>> {
    let tag = *der.get(at).ok_or("der ends where an element began")?;
    if tag & 0x1F == 0x1F {
        return Err(format!(
            "der: high tag numbers are not read (tag {tag:#04x})"
        ));
    }
    let first = *der.get(at + 1).ok_or("der ends where a length began")?;
    let (value, next) = if first < 0x80 {
        let end = at + 2 + first as usize;
        (der.get(at + 2..end).ok_or("der ends inside a value")?, end)
    } else if first == 0x80 {
        return Err("der: indefinite lengths are not read".to_string());
    } else {
        let wide = (first & 0x7F) as usize;
        if wide > 4 {
            return Err(format!("der: a {wide} byte length is not read"));
        }
        let mut length = 0usize;
        for byte in der
            .get(at + 2..at + 2 + wide)
            .ok_or("der ends inside a length")?
        {
            length = (length << 8) | *byte as usize;
        }
        let end = at + 2 + wide + length;
        (
            der.get(at + 2 + wide..end)
                .ok_or("der ends inside a value")?,
            end,
        )
    };
    Ok(Tlv {
        tag,
        value,
        raw: &der[at..next],
        next,
    })
}

/// the elements of a constructed value, in order, stopping at the first that
/// cannot be read so that a caller may take what it wants and ignore the rest
pub fn children(value: &[u8]) -> impl Iterator<Item = Result<Tlv<'_>>> {
    let mut at = 0;
    std::iter::from_fn(move || {
        if at >= value.len() {
            return None;
        }
        let tlv = read(value, at);
        at = match &tlv {
            Ok(tlv) => tlv.next,
            Err(_) => value.len(),
        };
        Some(tlv)
    })
}

/// the value of the single element of a given tag, or none when it is not there
pub fn find(der: &[u8], tag: u8) -> Option<&[u8]> {
    children(der)
        .flatten()
        .find(|each| each.tag == tag)
        .map(|each| each.value)
}

/// the value of every element of a given tag
pub fn all(der: &[u8], tag: u8) -> Vec<&[u8]> {
    children(der)
        .flatten()
        .filter(|each| each.tag == tag)
        .map(|each| each.value)
        .collect()
}

/// a dotted number, as the oid of an algorithm or a name field reads
pub fn oid(value: &[u8]) -> Result<String> {
    let (first, rest) = value.split_first().ok_or("der: an oid with no bytes")?;
    let mut parts = vec![format!("{}", first / 40), format!("{}", first % 40)];
    let mut number: u64 = 0;
    for byte in rest {
        number = (number << 7) | u64::from(byte & 0x7F);
        if byte & 0x80 == 0 {
            parts.push(number.to_string());
            number = 0;
        }
    }
    Ok(parts.join("."))
}

/// an oid as bytes, for the fields this tool writes back out
pub fn oid_bytes(text: &str) -> Result<Vec<u8>> {
    let parts = text.split('.').map(|part| {
        part.parse::<u64>()
            .map_err(|_| format!("oid: {part} is not a number"))
    });
    let mut parts = parts.collect::<Result<Vec<u64>>>()?;
    if parts.len() < 2 {
        return Err(format!("oid: {text} has no first two numbers"));
    }
    let (first, second) = (parts.remove(0), parts.remove(0));
    if first > 2 || second > 39 {
        return Err(format!("oid: {text} has no first two numbers"));
    }
    let mut bytes = vec![(first * 40 + second) as u8];
    for number in parts {
        let mut number = number;
        let tail = number & 0x7F;
        number >>= 7;
        if number == 0 {
            bytes.push(tail as u8);
            continue;
        }
        let mut chunk = vec![tail as u8];
        while number > 0 {
            chunk.push(((number & 0x7F) | 0x80) as u8);
            number >>= 7;
        }
        chunk.reverse();
        bytes.extend(chunk);
    }
    Ok(bytes)
}

fn length(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
        return;
    }
    let bytes = len.to_be_bytes();
    let first = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len() - 1);
    let wide = &bytes[first..];
    out.push(0x80 | wide.len() as u8);
    out.extend(wide);
}

/// append one element
pub fn write(out: &mut Vec<u8>, tag: u8, value: &[u8]) {
    out.push(tag);
    length(out, value.len());
    out.extend(value);
}

/// append an integer, which is written with no leading zeroes and a spare byte
/// when its top bit would otherwise read as a sign
pub fn write_integer(out: &mut Vec<u8>, bytes: &[u8]) {
    let digits = bytes
        .iter()
        .position(|byte| *byte != 0)
        .map(|first| &bytes[first..])
        .unwrap_or(&bytes[bytes.len().saturating_sub(1)..]);
    let mut value = Vec::new();
    if digits.first().is_some_and(|byte| byte & 0x80 != 0) {
        value.push(0);
    }
    value.extend(digits);
    write(out, 0x02, &value);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_short_length() {
        let tlv = read(&[0x02, 0x01, 0x7f], 0).unwrap();
        assert_eq!((tlv.tag, tlv.value, tlv.next), (0x02, &[0x7f][..], 3));
        assert_eq!(tlv.raw, &[0x02, 0x01, 0x7f][..]);
    }

    #[test]
    fn reads_a_long_length() {
        let long = [0x30, 0x81, 0x80];
        let mut der = long.to_vec();
        der.extend(vec![0; 0x80]);
        let tlv = read(&der, 0).unwrap();
        assert_eq!((tlv.value.len(), tlv.next), (0x80, der.len()));
    }

    #[test]
    fn refuses_what_it_cannot_walk() {
        assert!(read(&[0x30, 0x80], 0).is_err());
        assert!(read(&[0x9F, 0x20, 0x00], 0).is_err());
        assert!(read(&[0x02, 0x05, 0x00], 0).is_err());
    }

    #[test]
    fn walks_children_and_finds_by_tag() {
        let body = [0x02, 0x01, 0x01, 0x04, 0x01, 0x02];
        assert_eq!(children(&body).count(), 2);
        assert_eq!(find(&body, 0x04), Some(&[0x02][..]));
        assert_eq!(find(&body, 0x05), None);
    }

    #[test]
    fn reads_and_writes_oids() {
        assert_eq!(
            oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]).unwrap(),
            "1.2.840.113549.1.1.11"
        );
        assert_eq!(
            oid_bytes("1.2.840.113549.1.1.11").unwrap(),
            vec![0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]
        );
        assert_eq!(oid_bytes("1.3.101.112").unwrap(), vec![0x2b, 0x65, 0x70]);
        assert_eq!(
            oid_bytes("1.2.999999.3").unwrap(),
            vec![0x2a, 0xBD, 0x84, 0x3F, 0x03]
        );
        assert!(
            oid_bytes("2.999.1").is_err(),
            "only the first two numbers share a byte"
        );
    }

    #[test]
    fn writes_what_it_reads() {
        let mut out = Vec::new();
        write(&mut out, 0x04, &[7; 200]);
        let tlv = read(&out, 0).unwrap();
        assert_eq!((tlv.tag, tlv.value.len()), (0x04, 200));
    }

    #[test]
    fn writes_integers_the_way_der_wants_them() {
        let one = |bytes: &[u8]| {
            let mut out = Vec::new();
            write_integer(&mut out, bytes);
            out
        };
        assert_eq!(one(&[0x09]), vec![0x02, 0x01, 0x09]);
        assert_eq!(one(&[0x00, 0x09]), vec![0x02, 0x01, 0x09]);
        assert_eq!(one(&[0x80]), vec![0x02, 0x02, 0x00, 0x80]);
        assert_eq!(one(&[0x00]), vec![0x02, 0x01, 0x00]);
    }
}
