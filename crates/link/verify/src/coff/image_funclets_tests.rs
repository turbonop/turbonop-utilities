//! `compare` on `tools/turbonop-lib/winrt/funclets/run.cmd`'s programs
//! (testdata/turbonop-lib/funclets): a class's two constructors, each with an
//! exception funclet the PDB names `` `Box::Box'::`1'::dtor$0 ``, in two
//! members of a library, linked against it (`lib`) and against it folded
//! (`fold`), where the funclets moved with their constructors into
//! turbonop-lib's synthesized member. Their labels, qualified with their
//! modules, paired in address order: equivalent; and a byte of a moved
//! funclet changed, caught.

use super::*;

fn funclets(name: &str) -> Files {
    (
        fixture(&format!("funclets/{name}.exe")),
        fixture(&format!("funclets/{name}.pdb")),
    )
}

const MOVED: &str = "procedures and data of a name several modules have, in another module (folded functions' funclets move), paired in address order";

#[test]
fn funclets_of_one_name_moved_by_folding_pair() {
    let (a, b) = (funclets("lib"), funclets("fold"));
    let r = run(&a, &b);
    assert!(r.passed(), "{}", r.text());
    assert!(
        r.finding(Severity::Expected, MOVED).is_some(),
        "{}",
        r.text()
    );
    // A byte of one of the moved funclets.
    let l = Linked::read(&b.0, &b.1, "the program").unwrap();
    let funclet = l
        .labels
        .iter()
        .find(|x| x.name.starts_with(b"`Box::Box'::`1'::dtor$0 (turbonop-lib"))
        .expect("a moved funclet")
        .rva;
    let at = offset(&b, funclet);
    let mut image = b.0.clone();
    image[at] ^= 0x01;
    let r = run(&a, &(image, b.1.clone()));
    assert!(
        r.failed("functions or data whose bytes differ"),
        "{}",
        r.text()
    );
}
