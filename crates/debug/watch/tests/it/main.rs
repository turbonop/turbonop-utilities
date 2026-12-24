//! Programs of ours run (`tools/deps/run.c`), and what is said of each: on
//! Windows and Linux, the ones that there are such programs for.

#[cfg(any(windows, target_os = "linux"))]
mod runs;

use turbonop_global_alloc as _;
