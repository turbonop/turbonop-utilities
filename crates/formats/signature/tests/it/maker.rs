//! Certificates and signatures made here, to be as wrong as a test needs:
//! by P-256 keys that are nothing but a number (a signature by one is the
//! same each time).

use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature, SigningKey};
use turbonop_signature::crypto::Hash;
use turbonop_signature::der::{encode, tag};
use turbonop_signature::oid;

pub fn key(n: u8) -> SigningKey {
    SigningKey::from_slice(&[n; 32]).unwrap()
}

/// The element `tag` of `parts`.
pub fn all(tag: u8, parts: &[Vec<u8>]) -> Vec<u8> {
    encode(tag, &parts.concat())
}

pub fn sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    all(tag::SEQUENCE, parts)
}

pub fn object(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted.split('.').map(|a| a.parse().unwrap()).collect();
    let mut body = Vec::new();
    for arc in std::iter::once(arcs[0] * 40 + arcs[1]).chain(arcs[2..].iter().copied()) {
        let mut groups = vec![(arc & 0x7F) as u8];
        let mut rest = arc >> 7;
        while rest > 0 {
            groups.push((rest & 0x7F) as u8 | 0x80);
            rest >>= 7;
        }
        body.extend(groups.iter().rev());
    }
    encode(tag::OID, &body)
}

fn algorithm(dotted: &str) -> Vec<u8> {
    sequence(&[object(dotted)])
}

fn name(common: &str) -> Vec<u8> {
    let part = sequence(&[object("2.5.4.3"), encode(0x0C, common.as_bytes())]);
    sequence(&[encode(tag::SET, &part)])
}

fn bits(bytes: &[u8]) -> Vec<u8> {
    encode(tag::BIT_STRING, &[&[0], bytes].concat())
}

fn sign(key: &SigningKey, message: &[u8]) -> Vec<u8> {
    let signature: Signature = key.sign_prehash(&Hash::Sha256.digest(message)).unwrap();
    let bytes = signature.to_bytes();
    let integer = |half: &[u8]| encode(tag::INTEGER, &[&[0], half].concat());
    sequence(&[integer(&bytes[..32]), integer(&bytes[32..])])
}

/// What a certificate says.
pub struct Made<'a> {
    pub subject: &'a str,
    pub key: &'a SigningKey,
    pub issuer: &'a str,
    pub issuer_key: &'a SigningKey,
    pub years: (u32, u32),
    pub extensions: Vec<Vec<u8>>,
}

impl Made<'_> {
    pub fn certificate(&self) -> Vec<u8> {
        let year = |y: u32| encode(tag::GENERALIZED_TIME, format!("{y}0101000000Z").as_bytes());
        let point = self.key.verifying_key().to_sec1_point(false);
        let to_sign = sequence(&[
            encode(0xA0, &encode(tag::INTEGER, &[2])),
            encode(tag::INTEGER, &[1]),
            algorithm(oid::ECDSA_WITH_SHA256),
            name(self.issuer),
            sequence(&[year(self.years.0), year(self.years.1)]),
            name(self.subject),
            sequence(&[
                sequence(&[object(oid::EC_PUBLIC_KEY), object(oid::P256)]),
                bits(point.as_bytes()),
            ]),
            encode(0xA3, &sequence(&self.extensions)),
        ]);
        let signature = sign(self.issuer_key, &to_sign);
        sequence(&[to_sign, algorithm(oid::ECDSA_WITH_SHA256), bits(&signature)])
    }
}

fn extension(dotted: &str, value: &[u8]) -> Vec<u8> {
    sequence(&[object(dotted), encode(tag::OCTET_STRING, value)])
}

/// That it is an authority's, with at most `below` more below it.
pub fn authority(below: Option<u8>) -> Vec<u8> {
    let mut parts = vec![encode(tag::BOOLEAN, &[0xFF])];
    parts.extend(below.map(|n| encode(tag::INTEGER, &[n])));
    extension(oid::BASIC_CONSTRAINTS, &sequence(&parts))
}

/// What its key is for: `bits`, the first the highest.
pub fn key_usage(bits: u8) -> Vec<u8> {
    extension(oid::KEY_USAGE, &encode(tag::BIT_STRING, &[0, bits]))
}

pub fn extended_usage(dotted: &str) -> Vec<u8> {
    extension(oid::EXTENDED_KEY_USAGE, &sequence(&[object(dotted)]))
}

/// A SignedData of `content` (an element, of the type `kind`), by the
/// certificate `issuer` gave, and its key.
pub struct Signed<'a> {
    pub kind: &'a str,
    pub content: Vec<u8>,
    pub issuer: &'a str,
    pub key: &'a SigningKey,
    pub certificates: Vec<Vec<u8>>,
    /// The unsigned attributes, made of the signature.
    pub unsigned: &'a dyn Fn(&[u8]) -> Vec<Vec<u8>>,
}

pub fn attribute(dotted: &str, value: Vec<u8>) -> Vec<u8> {
    sequence(&[object(dotted), encode(tag::SET, &value)])
}

impl Signed<'_> {
    pub fn der(&self) -> Vec<u8> {
        let digested = turbonop_signature::der::parse(&self.content).unwrap().body;
        let attributes = [
            attribute(oid::CONTENT_TYPE, object(self.kind)),
            attribute(
                oid::MESSAGE_DIGEST,
                encode(tag::OCTET_STRING, &Hash::Sha256.digest(digested)),
            ),
        ]
        .concat();
        let signature = sign(self.key, &encode(tag::SET, &attributes));
        let unsigned = (self.unsigned)(&signature);
        let mut signer = vec![
            encode(tag::INTEGER, &[1]),
            sequence(&[name(self.issuer), encode(tag::INTEGER, &[1])]),
            algorithm(oid::SHA256),
            encode(0xA0, &attributes),
            algorithm(oid::ECDSA_WITH_SHA256),
            encode(tag::OCTET_STRING, &signature),
        ];
        if !unsigned.is_empty() {
            signer.push(all(0xA1, &unsigned));
        }
        let data = sequence(&[
            encode(tag::INTEGER, &[1]),
            encode(tag::SET, &algorithm(oid::SHA256)),
            sequence(&[object(self.kind), encode(0xA0, &self.content)]),
            all(0xA0, &self.certificates),
            encode(tag::SET, &sequence(&signer)),
        ]);
        sequence(&[object(oid::SIGNED_DATA), encode(0xA0, &data)])
    }
}

/// What Authenticode signs: an image's hash.
pub fn image_hash(digest: &[u8]) -> Vec<u8> {
    sequence(&[
        sequence(&[object(oid::SPC_PE_IMAGE_DATA)]),
        sequence(&[algorithm(oid::SHA256), encode(tag::OCTET_STRING, digest)]),
    ])
}

/// What a timestamp signs: the hash of `signature`, at the start of `year`.
pub fn timestamp(signature: &[u8], year: u32) -> Vec<u8> {
    let info = sequence(&[
        encode(tag::INTEGER, &[1]),
        object("1.2.3"),
        sequence(&[
            algorithm(oid::SHA256),
            encode(tag::OCTET_STRING, &Hash::Sha256.digest(signature)),
        ]),
        encode(tag::INTEGER, &[1]),
        encode(
            tag::GENERALIZED_TIME,
            format!("{year}0601000000Z").as_bytes(),
        ),
    ]);
    encode(tag::OCTET_STRING, &info)
}
