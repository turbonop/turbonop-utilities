// Arithmetic that can overflow, in Rust, with its overflow checks or without
// (see build.cmd).
#[unsafe(no_mangle)]
pub extern "C" fn scaled(by: i32, of: usize) -> i32 {
    let all = [3, 5, 7];
    all[of] * by + 1
}
