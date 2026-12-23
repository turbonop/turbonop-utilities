//! The roots trusted: Microsoft's and Apple's, and the public code
//! signing and timestamping authorities (see tools/signature/roots.py),
//! and any the caller adds (as `hexcavator signature --root <file>` does).
//!
//! Trust is ours to say, the same on every platform: not the machine's
//! store, and without checking revocation (that needs the network).

use std::sync::OnceLock;

use crate::x509::{Certificate, hex};

#[path = "roots_list.rs"]
mod list;

static BUNDLED: OnceLock<Vec<Certificate<'static>>> = OnceLock::new();

fn bundled() -> &'static [Certificate<'static>] {
    BUNDLED.get_or_init(|| {
        list::ROOTS
            .iter()
            .filter_map(|(_, _, der)| Certificate::from_der(der).ok())
            .collect()
    })
}

/// The roots trusted: those bundled, and those added to it (of which
/// another `Roots` knows nothing).
#[derive(Clone, Debug, Default)]
pub struct Roots {
    added: Vec<Added>,
}

/// A root the caller trusts.
#[derive(Clone, Debug)]
struct Added {
    name: String,
    sha256: String,
    der: Vec<u8>,
}

impl Roots {
    /// Trusts the certificate `data` (DER, or PEM) too.
    ///
    /// # Errors
    ///
    /// Why it isn't a certificate, if it isn't one.
    pub fn add(&mut self, data: &[u8]) -> Result<(), String> {
        let der = pem(data).unwrap_or_else(|| data.to_vec());
        let certificate = Certificate::from_der(&der).map_err(|e| e.to_string())?;
        let name = certificate.subject.short();
        let sha256 = hex(&crate::crypto::Hash::Sha256.digest(&der));
        self.added.push(Added { name, sha256, der });
        Ok(())
    }

    /// Every one.
    pub fn all(&self) -> Vec<Certificate<'_>> {
        let added = self.added.iter();
        bundled()
            .iter()
            .cloned()
            .chain(added.filter_map(|a| Certificate::from_der(&a.der).ok()))
            .collect()
    }

    /// The name of the one with SHA-256 thumbprint `sha256` (lowercase
    /// hex), if it is one.
    pub fn name(&self, sha256: &str) -> Option<&str> {
        if let Some((name, _, _)) = list::ROOTS.iter().find(|(_, t, _)| *t == sha256) {
            return Some(name);
        }
        self.added
            .iter()
            .find(|a| a.sha256 == sha256)
            .map(|a| a.name.as_str())
    }
}

/// The bundled roots: (name, SHA-256 thumbprint).
pub fn bundled_names() -> impl Iterator<Item = (&'static str, &'static str)> {
    list::ROOTS.iter().map(|(n, t, _)| (*n, *t))
}

/// The first certificate of a PEM file, decoded.
fn pem(data: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(data).ok()?;
    let start = text.find("-----BEGIN CERTIFICATE-----")? + "-----BEGIN CERTIFICATE-----".len();
    let end = start + text[start..].find("-----END CERTIFICATE-----")?;
    decode_base64(&text[start..end])
}

pub(crate) fn decode_base64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            b' ' | b'\r' | b'\n' | b'\t' => continue,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits).to_le_bytes()[0]);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_bundled_root_parses_and_signs_itself() {
        for (name, sha256, der) in list::ROOTS {
            let c = Certificate::from_der(der).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(
                hex(&crate::crypto::Hash::Sha256.digest(der)),
                *sha256,
                "{name}"
            );
            assert!(c.is_self_issued(), "{name}");
            // (One old VeriSign root signs itself with MD2, which we don't
            // compute: it's trusted for its thumbprint.)
            match crate::crypto::verify(
                &c.public_key,
                &c.signature_algorithm,
                None,
                c.tbs,
                c.signature,
            ) {
                Ok(()) => {}
                Err(crate::crypto::Failure::Unsupported(_))
                    if c.signature_algorithm.oid == "1.2.840.113549.1.1.2" => {}
                Err(e) => panic!("{name}: {e}"),
            }
        }
        assert_eq!(bundled().len(), list::ROOTS.len());
    }

    #[test]
    fn pem_decodes() {
        assert_eq!(decode_base64("aGV4Y2F2YXRvcg==").unwrap(), b"hexcavator");
    }
}
