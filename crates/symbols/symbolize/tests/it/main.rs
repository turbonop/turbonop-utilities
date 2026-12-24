//! The integration tests, as one binary.

use turbonop_global_alloc as _;

#[path = "../../../symbol-server/tests/it/local.rs"]
mod local;
mod pdb;
mod server;
