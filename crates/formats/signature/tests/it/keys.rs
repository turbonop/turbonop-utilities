//! Signatures by DSA keys and by P-521 ones, as `jarsigner` made them
//! (tools/signature/packages.py), and by keys and with numbers that nobody
//! would have made.

use turbonop_signature::cms::SignedData;
use turbonop_signature::crypto::{Failure, verify};
use turbonop_signature::der::{encode, tag};
use turbonop_signature::x509::{Algorithm, Certificate, PublicKey};
use turbonop_signature::{Roots, Status, of_file, oid};
use turbonop_zip::Archive;

use super::testdata;

fn file(jar: &str, name: &str) -> Vec<u8> {
    let data = testdata(jar);
    let zip = Archive::parse(&data).unwrap();
    let entry = zip.entries().iter().find(|e| e.name() == name).unwrap();
    zip.read(entry).unwrap().into_owned()
}

/// `check` of a signature block's certificate, and of what it signs itself.
fn with(block: &str, check: impl FnOnce(&Certificate<'_>)) {
    let jar = if block.contains("DSA") {
        "signature/dsa.jar"
    } else {
        "signature/p521.jar"
    };
    let der = file(jar, block);
    let signed = SignedData::from_der(&der).unwrap();
    check(&signed.certificates[0]);
}

fn itself(c: &Certificate<'_>, key: &PublicKey<'_>, signature: &[u8]) -> Result<(), Failure> {
    verify(key, &c.signature_algorithm, None, c.tbs, signature)
}

#[test]
fn as_jarsigner_signed() {
    for (jar, algorithms) in [
        (
            "signature/dsa.jar",
            ["dsa-with-SHA1", "dsa-with-SHA224", "dsa-with-SHA256"],
        ),
        (
            "signature/p521.jar",
            ["ecdsa-with-SHA1", "ecdsa-with-SHA256", "ecdsa-with-SHA512"],
        ),
    ] {
        let found = of_file(&testdata(jar), &Roots::default()).unwrap();
        let mut names = Vec::new();
        for s in &found.packages {
            let signer = s.signer.as_ref().unwrap();
            let check = signer
                .checks
                .iter()
                .find(|c| c.name == "Signature")
                .unwrap();
            assert_eq!(check.status, Status::Pass, "{jar}: {check:?}");
            names.push(signer.signature_algorithm.clone());
        }
        names.sort();
        assert_eq!(names, algorithms, "{jar}");
    }
}

#[test]
fn keys_described() {
    for (block, says) in [
        ("META-INF/DSA1024.DSA", "DSA 1024"),
        ("META-INF/DSA2048.DSA", "DSA 2048"),
        ("META-INF/DSA3072.DSA", "DSA 3072"),
        ("META-INF/P521-512.EC", "ECDSA P-521"),
    ] {
        with(block, |c| {
            assert_eq!(c.public_key.describe(), says);
            assert_eq!(itself(c, &c.public_key, c.signature), Ok(()), "{block}");
        });
    }
}

/// No byte of a signature may change.
#[test]
fn a_changed_signature() {
    for block in ["META-INF/DSA2048.DSA", "META-INF/P521-512.EC"] {
        with(block, |c| {
            for i in 0..c.signature.len() {
                let mut other = c.signature.to_vec();
                other[i] ^= 1;
                assert_eq!(
                    itself(c, &c.public_key, &other),
                    Err(Failure::Invalid),
                    "{block}: {i}"
                );
            }
            for size in 0..c.signature.len() {
                assert_eq!(
                    itself(c, &c.public_key, &c.signature[..size]),
                    Err(Failure::Invalid)
                );
            }
        });
    }
}

fn integer(n: &[u8]) -> Vec<u8> {
    encode(tag::INTEGER, &[&[0], n].concat())
}

fn sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    encode(tag::SEQUENCE, &parts.concat())
}

/// r and s of 0, 1, and more than any may be: none signs anything.
#[test]
fn numbers_out_of_range() {
    let (zero, one, most) = (vec![0], vec![1], vec![0xFF; 28]);
    let huge = vec![0xFF; 400];
    for block in ["META-INF/DSA2048.DSA", "META-INF/P521-512.EC"] {
        with(block, |c| {
            for r in [&zero, &one, &most, &huge] {
                for s in [&zero, &one, &most, &huge] {
                    let signature = sequence(&[integer(r), integer(s)]);
                    let found = itself(c, &c.public_key, &signature);
                    assert_eq!(found, Err(Failure::Invalid), "{block}");
                }
            }
        });
    }
}

/// Keys whose numbers can't be a DSA key's: said not to be checked, and
/// nothing panics or takes long.
#[test]
fn impossible_dsa_keys() {
    with("META-INF/DSA2048.DSA", |c| {
        let [p, q, g, y] = c.public_key.dsa().unwrap();
        let even = |n: &[u8]| [&n[..n.len() - 1], &[n[n.len() - 1] & 0xFE]].concat();
        let (zero, one, long) = (vec![0], vec![1], vec![0xFF; 3000]);
        let of = |[p, q, g, y]: [&[u8]; 4]| {
            let parameters = sequence(&[integer(p), integer(q), integer(g)]);
            let algorithm = sequence(&[
                encode(tag::OID, &[0x2A, 0x86, 0x48, 0xCE, 0x38, 4, 1]),
                parameters,
            ]);
            let key = integer(y);
            let mut parts = turbonop_signature::der::parse(&algorithm).unwrap().reader();
            let name = parts.take("algorithm").unwrap().oid().unwrap().to_string();
            assert_eq!(name, oid::DSA);
            let algorithm = Algorithm {
                oid: name,
                params: parts.next().unwrap(),
            };
            itself(
                c,
                &PublicKey {
                    algorithm,
                    key: &key,
                    raw: &[],
                },
                c.signature,
            )
        };
        assert_eq!(of([p, q, g, y]), Ok(()));
        for bad in [&zero, &one, &long] {
            for i in 0..4 {
                let mut numbers = [p, q, g, y];
                numbers[i] = bad;
                assert!(of(numbers).is_err(), "{i}: {} bytes", bad.len());
            }
        }
        assert!(matches!(
            of([&even(p), q, g, y]),
            Err(Failure::Unsupported(_))
        ));
        assert!(of([p, &even(q), g, y]).is_err());
        assert!(of([p, q, p, y]).is_err());
        assert!(of([p, q, g, p]).is_err());
    });
}

/// A DSA key without its parameters: its issuer's, which aren't looked for.
#[test]
fn a_dsa_key_of_its_issuers_parameters() {
    with("META-INF/DSA1024.DSA", |c| {
        let mut key = c.public_key.clone();
        key.algorithm.params = None;
        assert_eq!(key.describe(), "DSA");
        let Err(Failure::Unsupported(why)) = itself(c, &key, c.signature) else {
            panic!("checked");
        };
        assert!(why.contains("issuer's"), "{why}");
    });
}
