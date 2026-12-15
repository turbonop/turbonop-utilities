//! Debug sections' relocations, crafted.

use super::*;

fn local(address: u32, symbolnum: u32) -> turbonop_macho_object::Relocation {
    turbonop_macho_object::Relocation {
        address,
        symbolnum,
        pcrel: false,
        length: 3,
        external: false,
        kind: 0,
        value: None,
    }
}

#[test]
fn local_relocations_naming_no_section_are_left_out() {
    let mut external = local(0x18, 7);
    external.external = true;
    // `R_ABS` (0) names no section.
    let relocations = [local(0x8, 2), local(0x10, 0), external];
    let map = local_relocations(&relocations);
    assert_eq!(map.into_iter().collect::<Vec<_>>(), [(0x8, 1)]);
}
