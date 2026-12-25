//! Java class files and JARs.
//!
//! - [`ClassFile`]: a class file's version (Java 1.1's to Java 27's, and
//!   preview features), the whole [`constant_pool`] (every tag, dynamic
//!   constants, modules and packages, method handles and types), access
//!   flags ([`access`]), this and super classes, interfaces, fields,
//!   methods, and every standard [`attributes`] (Code with its exception
//!   table and nested attributes, StackMapTable frames ([`stackmap`]),
//!   [`annotations`] of every kind with type annotations and defaults,
//!   Module, Record, BootstrapMethods, ...), with where each part lies.
//! - [`types`]: descriptors and generic signatures, parsed and written as
//!   Java writes them.
//! - [`bytecode`]: every JVM instruction decoded, `wide` and the switches'
//!   padding included; [`javap`] writes a class as `javap -v -p` does,
//!   constant pool references resolved to names.
//! - [`stack`]: what each instruction takes off the operand stack and puts
//!   on it.
//! - [`users`]: which method or field alone uses each constant.
//! - [`jar`]: JARs (on `turbonop-zip`): the [`manifest`] (main and
//!   per-entry sections, continuation lines), the multi-release layout,
//!   signature files, and each class's size; classes read on every core.
//!
//! Everything is read from the borrowed bytes and every read is checked:
//! damaged input gives errors, never a panic.
//!
//! # Evidence
//!
//! Covers class files of every version, and JARs. Leaves out: checking a
//! signed JAR's digests (turbonop-signature does), JMODs' own sections, and
//! the runtime image (jimage).
//!
//! Its oracles, and how they're checked:
//!
//! - JDK 21's `javap -v -p`: `tests/it/oracle.rs` (CI) writes every fixture
//!   class (testdata/java, built by tools/java/build.cmd) as it does, line
//!   for line against its committed output; where there's a JDK 21,
//!   `tests/it/jdk.rs` compares a sample of the JDK's own classes with its
//!   javap, live, and `tests/it/built.rs` the classes built here.
//! - What javac doesn't write: `tests/it/built.rs` (CI), classes built a
//!   byte at a time and read back.
//! - The machine's JDK, where there is one: every class read with no
//!   errors (`tests/it/jdk.rs`).
//! - [`users`]: its unit tests (CI), against what javap shows of the
//!   fixtures' constants; and that javac's have none that nothing uses.
//! - [`stack`]: every method of the fixtures (`tests/it/oracle.rs`, CI)
//!   and of the machine's JDK (`tests/it/jdk.rs`), by every path through it:
//!   the stack is as deep wherever paths meet, never less than empty, and
//!   at its deepest what javac recorded (`max_stack`; the JDK's, no more
//!   than that).
//! - JARs: `tests/it/jar.rs` (CI), against what the fixtures were built of.
//! - Damage: `tests/it/hostile.rs` (CI), and the `java` and `zip` fuzz
//!   targets.

#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

pub mod access;
pub mod annotations;
pub mod attributes;
pub mod bytecode;
mod class;
pub mod constant_pool;
pub mod jar;
pub mod javap;
pub mod manifest;
mod reader;
pub mod stack;
pub mod stackmap;
pub mod types;
pub mod users;

pub use attributes::{Attribute, AttributeValue, AttributesExt, Code};
pub use class::{
    ClassFile, ClassLayout, LATEST_MAJOR_VERSION, MAGIC, Member, PREVIEW_MINOR_VERSION, is_class,
    java_version_name,
};
pub use constant_pool::{Constant, ConstantPool};
pub use jar::Jar;
pub use manifest::Manifest;

#[cfg(test)]
mod tests {
    #[test]
    fn types_are_send_and_sync() {
        fn check<T: Send + Sync>() {}
        check::<crate::ClassFile<'_>>();
        check::<crate::Jar<'_>>();
    }
}
