//! what a certificate says, read straight from its der
//!
//! the tool needs five things from a certificate: who it is about, who signed
//! it, when it stops being valid, its fingerprint, and its public key so that a
//! recovered private key can be named for it. those are walked out of the der
//! here rather than by a general parser, since a certificate this file cannot
//! walk is one whose parts are named and refused, not silently misread.

use rsa::pkcs1v15::VerifyingKey as Rsa;
use sha2::{Digest as _, Sha256};
use signature::Verifier as _;

use crate::der::{self, Tlv};
use crate::pem;

/// one certificate, with the text the tool prints about it
#[derive(Clone, Debug)]
pub struct Cert {
    pub pem: String,
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub fingerprint: String,
    /// what identifies this certificate's public key, for pairing a key with it
    public_key: String,
    /// the bytes a signature covers
    signed: Vec<u8>,
    signature: Vec<u8>,
    signature_algorithm: String,
    /// the subject public key info, whole, for a signature to be checked with
    spki: Vec<u8>,
}

/// the parts of a certificate, in the order they are written, with the optional
/// version skipped out of the way
fn parts(body: &[u8]) -> Vec<Tlv<'_>> {
    let mut found: Vec<Tlv> = der::children(body).flatten().collect();
    if found.first().is_some_and(|each| each.tag == 0xA0) {
        found.remove(0);
    }
    found
}

impl Cert {
    /// read a certificate from the pem an app carries
    pub fn read(pem: &str) -> Result<Cert, String> {
        let (label, der) = crate::pem::decode(pem)?;
        if !label.contains("CERTIFICATE") {
            return Err(format!("certificate: a {label} is not a certificate"));
        }
        Self::read_der(&der).map(|cert| Cert {
            pem: pem.to_string(),
            ..cert
        })
    }

    /// read a certificate from der, which is how one is found in an apk's
    /// signing block, where there is no pem around it
    pub fn read_der(der: &[u8]) -> Result<Cert, String> {
        let pem = crate::pem::encode("CERTIFICATE", der);
        let outer = der::read(der, 0)?;
        if outer.tag != 0x30 {
            return Err("certificate: not a sequence".to_string());
        }
        let mut outer_parts: Vec<Tlv> = der::children(outer.value).flatten().collect();
        if outer_parts.len() != 3 {
            return Err("certificate: not a signed certificate".to_string());
        }
        let signature = bit_string(&outer_parts.pop().expect("three parts"))?;
        let algorithm = outer_parts.pop().expect("two parts");
        let algorithms: Vec<Tlv> = der::children(algorithm.value).flatten().collect();
        let signature_algorithm = der::oid(
            algorithms
                .first()
                .ok_or("certificate: a signature with no algorithm")?
                .value,
        )?;
        let tbs = outer_parts.pop().expect("one part");
        let inside = parts(tbs.value);
        if inside.len() < 6 {
            return Err("certificate: too few parts to be one".to_string());
        }
        let (issuer, validity, subject, spki) = (&inside[2], &inside[3], &inside[4], &inside[5]);
        let (public_key, _) = public_key(spki)?;
        let (not_before, not_after) = validity_of(validity)?;
        Ok(Cert {
            pem: pem.to_string(),
            subject: name(subject)?,
            issuer: name(issuer)?,
            not_before,
            not_after,
            fingerprint: fingerprint(der),
            public_key,
            signed: tbs.raw.to_vec(),
            signature,
            signature_algorithm,
            spki: spki.raw.to_vec(),
        })
    }

    /// whether this certificate is its own authority
    pub fn self_signed(&self) -> bool {
        self.subject == self.issuer
    }

    /// whether the certificate's public key is the one a private key belongs to
    pub fn holds(&self, public_key: &str) -> bool {
        self.public_key == public_key
    }

    /// the lines the tool prints about a certificate, written as the openssl
    /// command writes them so a config that matches on them keeps matching
    pub fn describe(&self) -> String {
        format!(
            "subject={}\nissuer={}\nnotBefore={}\nnotAfter={}\nsha256 Fingerprint={}\n",
            self.subject, self.issuer, self.not_before, self.not_after, self.fingerprint
        )
    }

    /// whether an authority's key signed this certificate, or None when the
    /// signature is of a kind this tool does not check
    pub fn signed_by(&self, authority: &Cert) -> Result<Option<bool>, String> {
        // an rsa signature is the der of the digest info it was made from, and
        // an ecdsa one is the der of a pair, both over these bytes
        macro_rules! rsa {
            ($digest:ty) => {{
                use rsa::pkcs8::DecodePublicKey as _;
                let signed = Rsa::<$digest>::from_public_key_der(&authority.spki)
                    .map_err(|why| signature::Error::from_source(why.to_string()))
                    .and_then(|key| {
                        let signature =
                            rsa::pkcs1v15::Signature::try_from(self.signature.as_slice())
                                .map_err(|why| signature::Error::from_source(why.to_string()))?;
                        key.verify(&self.signed, &signature)
                    });
                signed.is_ok()
            }};
        }
        macro_rules! ecdsa {
            ($key:ty, $signature:ty) => {{
                let signed = self
                    .authority_point(authority)
                    .map_err(signature::Error::from_source)
                    .and_then(|point| <$key>::from_sec1_bytes(&point))
                    .and_then(|key| {
                        let signature = <$signature>::try_from(self.signature.as_slice())?;
                        key.verify(&self.signed, &signature)
                    });
                signed.is_ok()
            }};
        }
        Ok(Some(match self.signature_algorithm.as_str() {
            "1.2.840.113549.1.1.11" => rsa!(rsa::sha2::Sha256),
            "1.2.840.113549.1.1.12" => rsa!(rsa::sha2::Sha384),
            "1.2.840.113549.1.1.13" => rsa!(rsa::sha2::Sha512),
            "1.2.840.10045.4.3.2" => ecdsa!(p256::ecdsa::VerifyingKey, p256::ecdsa::DerSignature),
            "1.2.840.10045.4.3.3" => ecdsa!(p384::ecdsa::VerifyingKey, p384::ecdsa::DerSignature),
            _ => return Ok(None),
        }))
    }

    /// the public key point of an authority, which is what an ecdsa signature
    /// is checked against
    fn authority_point(&self, authority: &Cert) -> Result<Vec<u8>, String> {
        let spki = der::read(&authority.spki, 0)?;
        let inside = parts(spki.value);
        bit_string(
            inside
                .get(1)
                .ok_or("certificate: an authority with no public key")?,
        )
    }
}

fn bit_string(element: &Tlv<'_>) -> Result<Vec<u8>, String> {
    if element.tag != 0x03 {
        return Err(format!(
            "certificate: a bit string was expected, got tag {:#04x}",
            element.tag
        ));
    }
    Ok(element.value.get(1..).unwrap_or(&[]).to_vec())
}

fn fingerprint(der: &[u8]) -> String {
    Sha256::digest(der)
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<String>>()
        .join(":")
}

/// a distinguished name, written as the openssl command writes one
fn name(element: &Tlv<'_>) -> Result<String, String> {
    let mut rounds = Vec::new();
    for round in parts(element.value) {
        let mut fields = Vec::new();
        for field in parts(round.value) {
            let inside = parts(field.value);
            if inside.len() != 2 {
                return Err("certificate: a name field is not a type and a value".to_string());
            }
            fields.push(format!(
                "{}={}",
                short_name(&der::oid(inside[0].value)?)?,
                text(&inside[1])?
            ));
        }
        rounds.push(fields.join(" + "));
    }
    Ok(rounds.join(", "))
}

/// the short name of a distinguished name field, or its oid when it has none
fn short_name(oid: &str) -> Result<String, String> {
    Ok(match oid {
        "2.5.4.3" => "CN",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.9" => "STREET",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "2.5.4.5" => "serialNumber",
        "2.5.4.12" => "title",
        "2.5.4.13" => "description",
        "2.5.4.15" => "businessCategory",
        "2.5.4.17" => "postalCode",
        "2.5.4.20" => "telephoneNumber",
        "2.5.4.23" => "pseudonym",
        "2.5.4.42" => "GN",
        "2.5.4.43" => "SN",
        "1.2.840.113549.1.9.1" => "emailAddress",
        "0.9.2342.19200300.100.1.1" => "DC",
        _ => return Ok(oid.to_string()),
    }
    .to_string())
}

/// a name's value, whatever string type it was written as
fn text(element: &Tlv<'_>) -> Result<String, String> {
    Ok(match element.tag {
        0x0c | 0x13 | 0x16 | 0x14 => String::from_utf8_lossy(element.value).into_owned(),
        0x1e => {
            let units: Vec<u16> = element
                .value
                .chunks(2)
                .map(|pair| u16::from_be_bytes(pair.try_into().unwrap_or([0, 0])))
                .collect();
            String::from_utf16_lossy(&units)
        }
        other => {
            return Err(format!(
                "certificate: a name written as tag {other:#04x} is not read"
            ));
        }
    })
}

/// the two dates a certificate is valid between
fn validity_of(element: &Tlv<'_>) -> Result<(String, String), String> {
    let inside = parts(element.value);
    if inside.len() != 2 {
        return Err("certificate: validity is not two dates".to_string());
    }
    Ok((time(&inside[0])?, time(&inside[1])?))
}

/// a date as the openssl command prints it, "Nov 24 17:56:13 2026 GMT"
fn time(element: &Tlv<'_>) -> Result<String, String> {
    let written = String::from_utf8_lossy(element.value).into_owned();
    let not = || format!("certificate: {written:?} is not a date");
    let (year, rest) = match element.tag {
        0x17 => {
            let short = written
                .get(..2)
                .ok_or_else(not)?
                .parse::<i32>()
                .map_err(|_| not())?;
            (
                if short >= 50 {
                    1900 + short
                } else {
                    2000 + short
                },
                written.get(2..).ok_or_else(not)?,
            )
        }
        0x18 => (
            written
                .get(..4)
                .ok_or_else(not)?
                .parse::<i32>()
                .map_err(|_| not())?,
            written.get(4..).ok_or_else(not)?,
        ),
        other => {
            return Err(format!(
                "certificate: a date written as tag {other:#04x} is not read"
            ));
        }
    };
    let rest = rest.get(..10).ok_or_else(not)?;
    let number = |at: usize| {
        rest.get(at..at + 2)
            .ok_or_else(not)?
            .parse::<usize>()
            .map_err(|_| not())
    };
    let (month, day) = (number(0)?, number(2)?);
    let (hour, minute, second) = (number(4)?, number(6)?, number(8)?);
    let names = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let month = names.get(month.saturating_sub(1)).copied().unwrap_or("???");
    Ok(format!(
        "{month} {day:>2} {hour:02}:{minute:02}:{second:02} {year} GMT"
    ))
}

/// what identifies a public key: its algorithm, its curve when it has one, and
/// the key itself. a certificate's own and a private key's have to come out the
/// same way for the two to be matched
fn public_key(spki: &Tlv<'_>) -> Result<(String, String), String> {
    let inside = parts(spki.value);
    if inside.len() < 2 {
        return Err(
            "certificate: a subject public key info is not an algorithm and a key".to_string(),
        );
    }
    let (algorithm, curve) = algorithm(&inside[0])?;
    let key = bit_string(&inside[1])?;
    Ok((format!("{algorithm}|{curve}|{}", hex(&key)), curve))
}

fn algorithm(element: &Tlv<'_>) -> Result<(String, String), String> {
    let inside = parts(element.value);
    let algorithm = der::oid(
        inside
            .first()
            .ok_or("certificate: an algorithm with no oid")?
            .value,
    )?;
    let curve = inside
        .get(1)
        .filter(|each| each.tag == 0x06)
        .map(|each| der::oid(each.value))
        .transpose()?
        .unwrap_or_default();
    Ok((algorithm, curve))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// the public half of a private key, in the form a certificate's own public key
/// is kept in, or None for a key this tool cannot read
pub fn public_key_of(private_key: &str) -> Option<String> {
    let (label, der) = pem::decode(private_key).ok()?;
    if label != "PRIVATE KEY" {
        return None;
    }
    let info = parts(der::read(&der, 0).ok()?.value);
    if info.len() < 3 {
        return None;
    }
    let (algorithm, curve) = algorithm(&info[1]).ok()?;
    // the private key of a pkcs8 file is itself der, wrapped in an octet string
    let secret = parts(info[2].value).into_iter().next()?;
    match algorithm.as_str() {
        // rsa: the modulus and the exponent, written back as a certificate carries them
        "1.2.840.113549.1.1.1" => {
            let inside = parts(secret.value);
            let mut public = Vec::new();
            der::write_integer(&mut public, inside.get(1)?.value);
            der::write_integer(&mut public, inside.get(2)?.value);
            let mut body = Vec::new();
            der::write(&mut body, 0x30, &public);
            Some(format!("{algorithm}||{}", hex(&body)))
        }
        // ec: the point the key was made with, which an ec key carries alongside it
        "1.2.840.10045.2.1" => {
            let carried = der::find(secret.value, 0xA1)?;
            let point = bit_string(&der::read(carried, 0).ok()?).ok()?;
            Some(format!("{algorithm}|{curve}|{}", hex(&point)))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{Cert, public_key_of};

    const ROOT: &str = include_str!("../tests/fixtures/root.crt");
    const LEAF: &str = include_str!("../tests/fixtures/leaf.crt");
    const LEAF_KEY: &str = include_str!("../tests/fixtures/leaf.key");
    const FORGED: &str = include_str!("../tests/fixtures/forged.crt");
    const RSA_ROOT: &str = include_str!("../tests/fixtures/other.crt");
    const RSA_LEAF: &str = include_str!("../tests/fixtures/rsa.crt");
    const RSA_KEY: &str = include_str!("../tests/fixtures/other.key");

    fn cert(text: &str) -> Cert {
        Cert::read(text).expect("a certificate")
    }

    #[test]
    fn reads_what_a_certificate_says() {
        let root = cert(ROOT);
        assert_eq!(
            root.subject,
            "C=US, O=Synthetic Authority, CN=Synthetic Root"
        );
        assert_eq!(root.issuer, root.subject);
        assert!(root.self_signed());
        assert_eq!(root.not_before, "Nov 24 18:28:15 2026 GMT");
        assert_eq!(root.not_after, "Nov 21 18:28:15 2036 GMT");
        assert_eq!(root.fingerprint.matches(':').count(), 31);
        let leaf = cert(LEAF);
        assert_eq!(leaf.subject, "C=US, O=Synthetic Phone, CN=Synthetic Leaf");
        assert!(!leaf.self_signed());
        assert_eq!(leaf.issuer, root.subject);
    }

    #[test]
    fn a_leaf_is_signed_by_the_authority_that_issued_it() {
        assert_eq!(cert(LEAF).signed_by(&cert(ROOT)).unwrap(), Some(true));
        assert_eq!(cert(FORGED).signed_by(&cert(ROOT)).unwrap(), Some(false));
        assert_eq!(
            cert(RSA_LEAF).signed_by(&cert(RSA_ROOT)).unwrap(),
            Some(true)
        );
        assert_eq!(cert(RSA_LEAF).signed_by(&cert(ROOT)).unwrap(), Some(false));
    }

    #[test]
    fn a_private_key_is_recognized_by_the_certificate_holding_its_public_key() {
        let leaf = cert(LEAF);
        assert!(leaf.holds(&public_key_of(LEAF_KEY).expect("an ec key")));
        assert!(!cert(ROOT).holds(&public_key_of(LEAF_KEY).unwrap()));
        let rsa = cert(RSA_LEAF);
        assert!(rsa.holds(&public_key_of(RSA_KEY).expect("an rsa key")));
        assert!(!leaf.holds(&public_key_of(RSA_KEY).unwrap()));
    }

    #[test]
    fn what_is_not_a_certificate_is_refused() {
        assert!(Cert::read("no pem here").is_err());
        assert!(Cert::read(LEAF_KEY).is_err(), "a key is not a certificate");
        assert!(public_key_of(ROOT).is_none(), "a certificate is not a key");
        assert!(
            public_key_of("-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----").is_none()
        );
    }
}
