//! Where a link's input files' bytes come from: each file mapped, and left
//! mapped until the process ends (everything a link refers to lives as
//! long as the link's data, so the bytes are handed out as `'static`).

use std::path::Path;

/// The bytes of the file at `path`, mapped.
pub fn read(path: &Path) -> std::io::Result<&'static [u8]> {
    let map = turbonop_mmap::Mmap::open(path)?;
    Ok(&Box::leak(Box::new(map))[..])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bytes are the file's.
    #[test]
    fn a_file_read_is_its_bytes() {
        let dir = std::env::temp_dir().join(format!("turbonop-link-inputs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("a.obj");
        std::fs::write(&p, b"bytes").unwrap();
        assert_eq!(read(&p).unwrap(), b"bytes");
        assert!(read(&dir.join("missing.obj")).is_err());
    }
}
