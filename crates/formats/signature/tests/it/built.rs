//! Chains of certificates, and timestamps, that prove nothing: each link's
//! signature is right, and what it says isn't.

use p256::ecdsa::SigningKey;
use turbonop_pe_image::ImageFile;
use turbonop_signature::crypto::Hash;
use turbonop_signature::{Roots, Signature, Status, authenticode, of_file, oid};

use crate::authenticode::security_entry;
use crate::maker::{
    Made, Signed, attribute, authority, extended_usage, image_hash, key, key_usage, timestamp,
};
use crate::{put_u32, testdata};

/// The usage of an authority's key (to sign certificates), and of others'.
const SIGNS_CERTIFICATES: u8 = 0x04;
const SIGNS: u8 = 0x80;

/// types.exe, with the signature `der` in its certificate table.
fn with(der: &[u8]) -> Vec<u8> {
    let mut data = unsigned();
    let start = data.len();
    let len = 8 + der.len();
    data.extend(u32::try_from(len).unwrap().to_le_bytes());
    data.extend([0x00, 0x02, 0x02, 0x00]);
    data.extend(der);
    data.resize(start + len.next_multiple_of(8), 0);
    let entry = security_entry(&data);
    let size = data.len() - start;
    put_u32(&mut data, entry, start);
    put_u32(&mut data, entry + 4, size);
    data
}

fn unsigned() -> Vec<u8> {
    let mut data = testdata("types/types.exe");
    data.resize(data.len().next_multiple_of(8), 0);
    data
}

struct Party {
    name: &'static str,
    key: SigningKey,
}

fn party(name: &'static str, n: u8) -> Party {
    Party { name, key: key(n) }
}

/// `to`'s certificate, by `by`.
fn issue(to: &Party, by: &Party, years: (u32, u32), extensions: Vec<Vec<u8>>) -> Vec<u8> {
    Made {
        subject: to.name,
        key: &to.key,
        issuer: by.name,
        issuer_key: &by.key,
        years,
        extensions,
    }
    .certificate()
}

/// The first signature of the image, signed by `by`'s key with a
/// certificate `issuer` gave, `certificates` with it, `roots` trusted.
fn signature(
    by: &Party,
    issuer: &Party,
    certificates: &[Vec<u8>],
    roots: &[&[u8]],
    unsigned_attributes: &dyn Fn(&[u8]) -> Vec<Vec<u8>>,
) -> Signature {
    let data = unsigned();
    let pe = ImageFile::parse(&data).unwrap();
    let digest = authenticode::image_hash(&pe, Hash::Sha256).unwrap();
    let der = Signed {
        kind: oid::SPC_INDIRECT_DATA,
        content: image_hash(&digest),
        issuer: issuer.name,
        key: &by.key,
        certificates: certificates.to_vec(),
        unsigned: unsigned_attributes,
    }
    .der();
    let mut trusted = Roots::default();
    for r in roots {
        trusted.add(r).unwrap();
    }
    let mut report = of_file(&with(&der), &trusted).unwrap();
    assert_eq!(report.authenticode.len(), 1);
    report.authenticode.remove(0)
}

fn no_attributes(_: &[u8]) -> Vec<Vec<u8>> {
    Vec::new()
}

const NOW: (u32, u32) = (2020, 2099);

fn signs_code() -> Vec<Vec<u8>> {
    vec![key_usage(SIGNS), extended_usage(oid::EKU_CODE_SIGNING)]
}

/// How a signature by "Signer" comes out, whose certificate "Between"
/// issued, whose own (that says `extensions`) the trusted root did.
fn through(extensions: Vec<Vec<u8>>) -> Signature {
    let (root, between, signer) = (party("Root", 1), party("Between", 2), party("Signer", 3));
    let root_certificate = issue(&root, &root, NOW, vec![authority(None)]);
    let certificates = [
        issue(&signer, &between, NOW, signs_code()),
        issue(&between, &root, NOW, extensions),
    ];
    signature(
        &signer,
        &between,
        &certificates,
        &[&root_certificate],
        &no_attributes,
    )
}

#[test]
fn a_chain_through_an_authority_is_valid() {
    let s = through(vec![authority(Some(0)), key_usage(SIGNS_CERTIFICATES)]);
    assert_eq!(s.status, Status::Pass, "{}", s.summary);
    assert_eq!(s.signer.unwrap().chain.unwrap().links.len(), 3);
    // (What says nothing of its use isn't limited.)
    let s = through(vec![authority(None)]);
    assert_eq!(s.status, Status::Pass, "{}", s.summary);
}

/// Anyone with a certificate for code signing has a key, which can sign
/// another's certificate as well as code.
#[test]
fn a_chain_through_what_is_no_authority_fails() {
    for extensions in [
        signs_code(),
        Vec::new(),
        vec![authority(None), key_usage(SIGNS)],
    ] {
        let s = through(extensions);
        assert_eq!(s.status, Status::Fail, "{}", s.summary);
        assert!(s.summary.starts_with("Chain: Between"), "{}", s.summary);
    }
    // An authority for something else.
    let s = through(vec![
        authority(None),
        extended_usage(oid::EKU_TIME_STAMPING),
    ]);
    assert_eq!(s.status, Status::Fail, "{}", s.summary);
    assert!(s.summary.starts_with("Usage: Between"), "{}", s.summary);
}

/// An authority that may only issue signers' certificates has issued
/// another authority's.
#[test]
fn a_chain_longer_than_it_may_be_fails() {
    let (root, first) = (party("Root", 1), party("First", 2));
    let (second, signer) = (party("Second", 3), party("Signer", 4));
    let root_certificate = issue(&root, &root, NOW, vec![authority(None)]);
    let made = |most: u8| {
        let certificates = [
            issue(&signer, &second, NOW, signs_code()),
            issue(&second, &first, NOW, vec![authority(None)]),
            issue(&first, &root, NOW, vec![authority(Some(most))]),
        ];
        signature(
            &signer,
            &second,
            &certificates,
            &[&root_certificate],
            &no_attributes,
        )
    };
    assert_eq!(made(1).status, Status::Pass);
    let s = made(0);
    assert_eq!(s.status, Status::Fail, "{}", s.summary);
    assert!(s.summary.starts_with("Chain: First"), "{}", s.summary);
}

/// A certificate another key signed, whatever name it gives.
#[test]
fn a_chain_with_an_altered_link_fails() {
    let (root, between, signer) = (party("Root", 1), party("Between", 2), party("Signer", 3));
    let impostor = party("Root", 9);
    let root_certificate = issue(&root, &root, NOW, vec![authority(None)]);
    let certificates = [
        issue(&signer, &between, NOW, signs_code()),
        issue(&between, &impostor, NOW, vec![authority(None)]),
    ];
    let s = signature(
        &signer,
        &between,
        &certificates,
        &[&root_certificate],
        &no_attributes,
    );
    assert_eq!(s.status, Status::Fail, "{}", s.summary);
    // And with the impostor's own certificate, it is not one trusted.
    let own = issue(&impostor, &impostor, NOW, vec![authority(None)]);
    let s = signature(
        &signer,
        &between,
        &[&certificates[..], &[own]].concat(),
        &[],
        &no_attributes,
    );
    assert_eq!(s.status, Status::Warn, "{}", s.summary);
}

/// A signer whose certificate has expired, with a timestamp from when it
/// was valid: it is as good as the timestamp.
#[test]
fn a_timestamp_proves_what_its_signer_can() {
    let (root, signer) = (party("Root", 1), party("Signer", 3));
    let (stamp_root, stamper) = (party("Stamps", 5), party("Stamper", 6));
    let root_certificate = issue(&root, &root, (2000, 2099), vec![authority(None)]);
    let stamp_root_certificate = issue(
        &stamp_root,
        &stamp_root,
        (2000, 2099),
        vec![authority(None)],
    );
    let certificates = [issue(&signer, &root, (2010, 2012), signs_code())];
    let stamped = |usage: &str, stamps_what: Option<&[u8]>, roots: &[&[u8]]| {
        let token = |signature: &[u8]| {
            let der = Signed {
                kind: oid::TST_INFO,
                content: timestamp(stamps_what.unwrap_or(signature), 2011),
                issuer: stamp_root.name,
                key: &stamper.key,
                certificates: vec![
                    issue(
                        &stamper,
                        &stamp_root,
                        (2000, 2099),
                        vec![key_usage(SIGNS), extended_usage(usage)],
                    ),
                    stamp_root_certificate.clone(),
                ],
                unsigned: &no_attributes,
            }
            .der();
            vec![attribute(oid::MS_RFC3161_TIMESTAMP, der)]
        };
        signature(&signer, &root, &certificates, roots, &token)
    };
    let both: &[&[u8]] = &[&root_certificate, &stamp_root_certificate];
    let s = stamped(oid::EKU_TIME_STAMPING, None, both);
    assert_eq!(s.status, Status::Pass, "{}", s.summary);
    // With none, it has expired.
    let s = signature(
        &signer,
        &root,
        &certificates,
        &[&root_certificate],
        &no_attributes,
    );
    assert_eq!(s.status, Status::Fail, "{}", s.summary);
    // By anyone, saying any time; by one whose certificate is for other
    // things; and of another signature.
    for s in [
        stamped(oid::EKU_TIME_STAMPING, None, &[&root_certificate]),
        stamped(oid::EKU_CODE_SIGNING, None, both),
        stamped(oid::EKU_TIME_STAMPING, Some(b"another"), both),
    ] {
        assert_eq!(s.status, Status::Fail, "{}", s.summary);
        assert!(s.summary.starts_with("Validity"), "{}", s.summary);
    }
}

/// A signature of another file, or of a hash of another length.
#[test]
fn a_wrong_digest_fails() {
    let (root, signer) = (party("Root", 1), party("Signer", 3));
    let root_certificate = issue(&root, &root, NOW, vec![authority(None)]);
    let mut trusted = Roots::default();
    trusted.add(&root_certificate).unwrap();
    let data = unsigned();
    let pe = ImageFile::parse(&data).unwrap();
    let right = authenticode::image_hash(&pe, Hash::Sha256).unwrap();
    let digests: [&[u8]; 4] = [&[7; 32], &right[..20], &[], &[&right[..], &[0]].concat()];
    for digest in digests {
        let der = Signed {
            kind: oid::SPC_INDIRECT_DATA,
            content: image_hash(digest),
            issuer: root.name,
            key: &signer.key,
            certificates: vec![issue(&signer, &root, NOW, signs_code())],
            unsigned: &no_attributes,
        }
        .der();
        let report = of_file(&with(&der), &trusted).unwrap();
        let s = &report.authenticode[0];
        assert_eq!(s.status, Status::Fail, "{}", s.summary);
        assert!(s.summary.starts_with("File hash"), "{}", s.summary);
    }
}
