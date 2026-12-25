//! What the image of a Java runtime holds (`lib/modules`): its modules'
//! classes, and their other files.

use turbonop_java::ClassFile;
use turbonop_java::runtime_image::{Header, Resource, RuntimeImage};

use super::contents::{Other, RESOURCES_GROUP, RUNTIME_IMAGE_GROUP};
use super::units::{Found, Holder, Packing, Place, Stored, Unit};
use super::{Charge, class};

/// What the runtime image `data` holds.
pub(super) fn found(data: &[u8], charge: Charge) -> Found {
    let mut all = Found::default();
    let len = data.len() as u64;
    let image = match RuntimeImage::parse(data) {
        Ok(image) => image,
        Err(e) => {
            all.contents.unread.push(e.to_string());
            all.contents
                .settle(len, |start, end| vec![(start, end, part("[not read]"))]);
            return all;
        }
    };
    let resources = &image.resources;
    // (Many of the same data would be read again for each: no more is than
    // the file holds.)
    let mut sum = 0u64;
    let is_read: Vec<bool> = resources
        .iter()
        .map(|r| {
            sum = sum.saturating_add(r.stored_size);
            sum <= len
        })
        .collect();
    let each = turbonop_par::map_costed(
        resources.len(),
        |i| resources[i].size + 64,
        |i| one(&image, &resources[i], is_read[i], charge),
    );
    for found in each {
        all.append(found, &Place::whole(len), Holder::Within(0), None);
    }
    let parts = parts(&image.header);
    all.contents.settle(len, |start, end| {
        let mut out = Vec::new();
        let mut at = start;
        for (to, name) in parts {
            let to = to.min(end);
            if to > at {
                out.push((at, to, part(name)));
                at = to;
            }
        }
        out
    });
    all
}

/// Where each part of an image but its resources ends, and its name.
fn parts(h: &Header<'_>) -> [(u64, &'static str); 6] {
    [
        (h.displacements.start, "[header]"),
        (h.offsets.start, "[hash table]"),
        (h.offsets.end, "[offsets]"),
        (h.locations.end, "[locations]"),
        (h.names.end, "[names]"),
        (u64::MAX, "[padding]"),
    ]
}

fn part(name: &str) -> Other {
    Other {
        name: name.into(),
        group: RUNTIME_IMAGE_GROUP,
    }
}

/// What a resource is: a class, a directory, or another file.
fn one(image: &RuntimeImage<'_>, r: &Resource<'_>, is_read: bool, charge: Charge) -> Found {
    let mut found = Found::default();
    let c = &mut found.contents;
    if r.is_directory() {
        let owner = c.other(RUNTIME_IMAGE_GROUP, "[directories]");
        c.part(r.offset, r.stored_size, owner);
        return found;
    }
    if r.extension == b"class" {
        let data = if is_read {
            image.read(r).map_err(|e| e.to_string())
        } else {
            Err("not read: the image's resources say they hold more than it does".into())
        };
        let file = data.as_ref().map_err(Clone::clone);
        let file = file.and_then(|d| ClassFile::parse(d).map_err(|e| e.to_string()));
        match file {
            Ok(file) => {
                let place = Place {
                    start: r.offset,
                    packed: r.stored_size,
                    whole: r.size,
                };
                class::add_class(c, &file, &place, None, charge);
                let module = String::from_utf8_lossy(r.module).into_owned();
                for class in &mut c.classes {
                    class.origin = Some(module.clone());
                }
                let start = usize::try_from(r.offset).unwrap_or(usize::MAX);
                let size = usize::try_from(r.stored_size).unwrap_or(0);
                found.units.push(Unit {
                    stored: Stored {
                        blob: 0,
                        start,
                        end: start.saturating_add(size),
                        packing: r.is_compressed.then_some(Packing::RuntimeImage(r.size)),
                    },
                    dex: None,
                    packed: r.stored_size,
                    whole: r.size,
                });
                return found;
            }
            Err(e) => c.unread.push(format!("{}: {e}", r.name())),
        }
    }
    let owner = c.other(RESOURCES_GROUP, &r.name());
    c.part(r.offset, r.stored_size, owner);
    found
}
