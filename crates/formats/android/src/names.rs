//! What resources are called: the numbers that compiled XML has instead of
//! names, back to what a person writes. Android's own are in a table here
//! (platform_names.txt, which tools/android/platform_names.py makes of an
//! SDK's platform); a package's are out of its table.

use std::collections::BTreeMap;
use std::sync::LazyLock;

/// The names of a package's resources and of its attributes' values. Those
/// of Android's own are always known, and needn't be here.
#[derive(Clone, Debug, Default)]
pub struct Names {
    /// The resources' (`string/app_name`), by their ids.
    pub resources: BTreeMap<u32, String>,
    /// What the values of its attributes are called, by the attributes' ids.
    pub symbols: BTreeMap<u32, Symbols>,
}

/// What an attribute's values are called.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Symbols {
    /// Whether several of them can be together.
    pub is_flags: bool,
    /// Each value, and its name.
    pub values: Vec<(u32, String)>,
}

impl Names {
    /// The name of the resource `id`: `string/app_name`, or Android's own
    /// `android:string/ok`.
    pub fn resource(&self, id: u32) -> Option<String> {
        let own = self.resources.get(&id).cloned();
        own.or_else(|| Some(format!("android:{}", PLATFORM.resources.get(&id)?)))
    }

    /// What `value` of the attribute `id` is called, if it is all known:
    /// `match_parent`, `left|top`.
    pub fn value(&self, id: u32, value: u32) -> Option<String> {
        let own = self.symbols.get(&id);
        own.or_else(|| PLATFORM.symbols.get(&id))?.name(value)
    }
}

impl Symbols {
    /// What `value` is called; of flags, the fewest names there are for it
    /// that are easily found. (A source can have had others for the same.)
    pub fn name(&self, value: u32) -> Option<String> {
        if let Some((_, name)) = self.values.iter().find(|v| v.0 == value) {
            return Some(name.clone());
        }
        if !self.is_flags || value == 0 {
            return None;
        }
        let within = |v: &&(u32, String)| v.0 != 0 && v.0 & !value == 0;
        let mut found: Vec<&(u32, String)> = Vec::new();
        for v in self.values.iter().filter(within) {
            // (Of several of one value, the first.)
            if found.len() < 32 && !found.iter().any(|f| f.0 == v.0) {
                found.push(v);
            }
        }
        let all = |of: &[&(u32, String)]| of.iter().fold(0, |all, f| all | f.0);
        if all(&found) != value {
            return None;
        }
        let mut least_first: Vec<u32> = found.iter().map(|v| v.0).collect();
        least_first.sort_by_key(|v| v.count_ones());
        // Those that have nothing in common, the most first (`end` and
        // `center_vertical`, not `end` and `center`), if they are enough.
        let mut left = value;
        let mut taken = Vec::new();
        for v in least_first.iter().rev() {
            if v & !left == 0 {
                left &= !v;
                taken.push(*v);
            }
        }
        if left == 0 {
            found.retain(|f| taken.contains(&f.0));
        } else {
            // Else without those that the others make up together.
            for v in least_first {
                let others: Vec<_> = found.iter().filter(|f| f.0 != v).copied().collect();
                if all(&others) == value {
                    found = others;
                }
            }
        }
        let names: Vec<&str> = found.iter().map(|f| &*f.1).collect();
        Some(names.join("|"))
    }
}

/// Android's own.
static PLATFORM: LazyLock<Names> = LazyLock::new(|| {
    // (The two parts have an empty line between them, whatever a checkout ends
    // lines with.)
    let mut lines = include_str!("platform_names.txt").lines();
    let mut names = Names::default();
    let mut attributes = BTreeMap::new();
    for line in lines.by_ref().take_while(|l| !l.is_empty()) {
        let mut words = line.split(' ');
        let first = words.next().and_then(|w| u32::from_str_radix(w, 16).ok());
        let (Some(first), Some(kind)) = (first, words.next()) else {
            continue;
        };
        for (id, name) in (first..).zip(words) {
            if kind == "attr" {
                attributes.insert(name, id);
            }
            names.resources.insert(id, format!("{kind}/{name}"));
        }
    }
    for line in lines {
        let mut words = line.split(' ');
        let id = words.next().and_then(|name| attributes.get(name));
        let (Some(id), Some(kind)) = (id, words.next()) else {
            continue;
        };
        let values = words.filter_map(|w| {
            let (name, value) = w.split_once('=')?;
            Some((u32::from_str_radix(value, 16).ok()?, name.to_string()))
        });
        let of = Symbols {
            is_flags: kind == "flags",
            values: values.collect(),
        };
        names.symbols.insert(*id, of);
    }
    names
});

#[cfg(test)]
mod tests {
    use super::*;

    /// (The ids and values are those of `android.R` and of the
    /// documentation of `Gravity` and `LayoutParams`.)
    #[test]
    fn android_s_own() {
        let names = Names::default();
        for (id, name) in [
            (0x0101_0036, "android:attr/textColorPrimary"),
            (0x0104_000A, "android:string/ok"),
            (0x0103_0237, "android:style/Theme.Material.Light"),
        ] {
            assert_eq!(names.resource(id).as_deref(), Some(name));
        }
        assert_eq!(names.resource(0x0100_0000), None);
        assert_eq!(names.resource(0x7F01_0000), None);

        let (width, gravity) = (0x0101_00F4, 0x0101_00AF);
        for (id, value, name) in [
            (width, u32::MAX, Some("match_parent")),
            (width, u32::MAX - 1, Some("wrap_content")),
            (width, 7, None),
            (gravity, 0x33, Some("left|top")),
            (gravity, 0x11, Some("center")),
            (gravity, 0x80_0015, Some("center_vertical|end")),
            (gravity, 0x100_0011, None),
            (gravity, 0, None),
            (7, 1, None),
        ] {
            assert_eq!(names.value(id, value).as_deref(), name, "{id:x} {value:x}");
        }
    }

    /// Every line of the table is read.
    #[test]
    fn the_whole_table() {
        let text = include_str!("platform_names.txt");
        let lines: Vec<&str> = text.lines().collect();
        let empty = lines.iter().position(|l| l.is_empty()).unwrap();
        let (resources, symbols) = (&lines[..empty], &lines[empty + 1..]);
        let count: usize = resources.iter().map(|l| l.split(' ').count() - 2).sum();
        assert_eq!(PLATFORM.resources.len(), count);
        assert_eq!(PLATFORM.symbols.len(), symbols.len());
        let values: usize = PLATFORM.symbols.values().map(|s| s.values.len()).sum();
        assert_eq!(values, text.matches('=').count());
        assert!(count > 3000 && values > 1000, "{count} {values}");
    }

    #[test]
    fn a_package_s_own() {
        let mut names = Names::default();
        names.resources.insert(5, "id/five".into());
        let of = Symbols {
            is_flags: false,
            values: vec![(1, "one".into()), (2, "two".into())],
        };
        names.symbols.insert(5, of);
        assert_eq!(names.resource(5).as_deref(), Some("id/five"));
        assert_eq!(names.value(5, 2).as_deref(), Some("two"));
        assert_eq!(names.value(5, 3), None);
    }
}
