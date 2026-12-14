//! How turbonop-arm64 decodes words: every encoding that matches, and how each
//! renders them, operand by operand; and how each encoding of its opcode
//! encodes its operands.
//! `cargo run -p turbonop-arm64 --example explain -- 3C72F89F 7F7EE7AB`

use turbonop_global_alloc as _;

fn main() {
    for arg in std::env::args().skip(1) {
        let word = u32::from_str_radix(arg.trim_start_matches("0x"), 16).expect("a hex word");
        let shown = turbonop_arm64::decode(word)
            .ok()
            .map(|i| turbonop_arm64::format(&i, 0));
        println!("{word:08X}: {shown:?}");
        print!("{}", turbonop_arm64::explain(word));
        if let Some(e) = turbonop_arm64::explain_encoding(word) {
            print!("encoding: {e}");
        }
    }
}
