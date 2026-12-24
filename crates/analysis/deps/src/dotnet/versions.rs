//! Versions of shared frameworks (semantic versioning 2.0), and which of
//! those installed a program gets (dotnet/runtime's
//! docs/design/features/framework-version-resolution.md).

use std::cmp::Ordering;

/// A framework's version: `8.0.34`, `10.0.0-rc.1.25451.107`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FrameworkVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    /// What says it comes before the release (empty: it is one).
    pub before_release: String,
}

impl FrameworkVersion {
    pub fn parse(text: &str) -> Option<Self> {
        // (What it was built from doesn't count.)
        let text = text.split('+').next()?;
        let (numbers, before_release) = match text.split_once('-') {
            Some((numbers, rest)) if !rest.is_empty() => (numbers, rest),
            Some(_) => return None,
            None => (text, ""),
        };
        let mut parts = numbers.split('.');
        let mut number = || parts.next()?.parse().ok();
        let version = Self {
            major: number()?,
            minor: number()?,
            patch: number()?,
            before_release: before_release.to_string(),
        };
        parts.next().is_none().then_some(version)
    }

    pub fn is_release(&self) -> bool {
        self.before_release.is_empty()
    }

    fn numbers(&self) -> (u32, u32, u32) {
        (self.major, self.minor, self.patch)
    }
}

impl std::fmt::Display for FrameworkVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.is_release() {
            write!(f, "-{}", self.before_release)?;
        }
        Ok(())
    }
}

impl Ord for FrameworkVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        self.numbers().cmp(&other.numbers()).then_with(|| {
            match (self.is_release(), other.is_release()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => identifiers(&self.before_release, &other.before_release),
            }
        })
    }
}

impl PartialOrd for FrameworkVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The order of two lists of identifiers: number by number, a number before
/// a word, a list before a longer one that starts with it.
fn identifiers(a: &str, b: &str) -> Ordering {
    let (mut a, mut b) = (a.split('.'), b.split('.'));
    loop {
        let order = match (a.next(), b.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => Ordering::Less,
            (Some(_), None) => Ordering::Greater,
            (Some(x), Some(y)) => match (x.parse::<u64>(), y.parse::<u64>()) {
                (Ok(x), Ok(y)) => x.cmp(&y),
                (Ok(_), Err(_)) => Ordering::Less,
                (Err(_), Ok(_)) => Ordering::Greater,
                (Err(_), Err(_)) => x.cmp(y),
            },
        };
        if order != Ordering::Equal {
            return order;
        }
    }
}

/// How far from the version asked for another may be.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Range {
    Exact,
    Patch,
    Minor,
    Major,
}

/// Which framework is asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Wanted {
    pub name: String,
    pub version: FrameworkVersion,
    pub range: Range,
    /// Whether the highest version of the range is taken, not the nearest.
    pub highest: bool,
}

/// What `rollForward`'s value `text` means; `None` if it is none.
pub(crate) fn roll_forward(text: &str) -> Option<(Range, bool)> {
    Some(match text.to_ascii_lowercase().as_str() {
        "disable" => (Range::Exact, false),
        "latestpatch" => (Range::Patch, false),
        "minor" => (Range::Minor, false),
        "latestminor" => (Range::Minor, true),
        "major" => (Range::Major, false),
        "latestmajor" => (Range::Major, true),
        _ => return None,
    })
}

impl Wanted {
    /// Whether `version` will do.
    fn takes(&self, version: &FrameworkVersion) -> bool {
        let asked = &self.version;
        version >= asked
            && match self.range {
                Range::Exact => version == asked,
                Range::Patch => (version.major, version.minor) == (asked.major, asked.minor),
                Range::Minor => version.major == asked.major,
                Range::Major => true,
            }
    }

    /// Which of those `installed` it gets.
    pub fn choose<'v>(&self, installed: &'v [FrameworkVersion]) -> Option<&'v FrameworkVersion> {
        // (A program that asks for a release gets one, if one will do.)
        let releases = || installed.iter().filter(|v| v.is_release());
        if self.version.is_release()
            && let Some(found) = self.choose_of(&releases().collect::<Vec<_>>())
        {
            return Some(found);
        }
        self.choose_of(&installed.iter().collect::<Vec<_>>())
    }

    fn choose_of<'v>(&self, versions: &[&'v FrameworkVersion]) -> Option<&'v FrameworkVersion> {
        let fit = versions.iter().copied().filter(|v| self.takes(v));
        let found = if self.highest { fit.max() } else { fit.min() }?;
        if self.range == Range::Exact || !found.is_release() {
            return Some(found);
        }
        // (Then its last patch.)
        versions
            .iter()
            .copied()
            .filter(|v| v.is_release() && (v.major, v.minor) == (found.major, found.minor))
            .max()
    }

    /// What asks for no less than both, if one's version will do for the
    /// other.
    pub fn with(&self, other: &Wanted) -> Option<Wanted> {
        let (low, high) = if self.version <= other.version {
            (self, other)
        } else {
            (other, self)
        };
        low.takes(&high.version).then(|| Wanted {
            name: high.name.clone(),
            version: high.version.clone(),
            range: low.range.min(high.range),
            highest: low.highest || high.highest,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(text: &str) -> FrameworkVersion {
        FrameworkVersion::parse(text).unwrap()
    }

    fn wanted(text: &str, roll: &str) -> Wanted {
        let (range, highest) = roll_forward(roll).unwrap();
        Wanted {
            name: "A".into(),
            version: version(text),
            range,
            highest,
        }
    }

    #[test]
    fn versions_in_order() {
        // (semver.org's own example.)
        let order = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
            "1.0.1",
            "1.2.0",
            "10.0.0",
        ];
        for pair in order.windows(2) {
            assert!(version(pair[0]) < version(pair[1]), "{pair:?}");
        }
        assert_eq!(version("8.0.1+abc").to_string(), "8.0.1");
        for bad in ["", "8", "8.0", "8.0.0.0", "8.x.0", "8.0.0-", "-1.0.0"] {
            assert_eq!(FrameworkVersion::parse(bad), None, "{bad}");
        }
    }

    /// The document's examples, and its table of settings.
    #[test]
    fn chosen() {
        let chosen = |asked: &str, roll: &str, installed: &[&str]| {
            let installed: Vec<_> = installed.iter().map(|v| version(v)).collect();
            let found = wanted(asked, roll)
                .choose(&installed)
                .map(ToString::to_string);
            found.unwrap_or_default()
        };
        assert_eq!(chosen("3.0.0", "Minor", &["3.0.0", "3.0.1-p"]), "3.0.0");
        assert_eq!(chosen("3.0.0", "Minor", &["3.0.1-p", "3.1.0"]), "3.1.0");
        assert_eq!(
            chosen("2.0.0", "LatestMajor", &["3.0.0", "3.0.1-p"]),
            "3.0.0"
        );
        assert_eq!(chosen("3.0.0", "minor", &["3.0.1-p"]), "3.0.1-p");
        assert_eq!(chosen("3.0.0", "Minor", &["3.0.0-p"]), "");
        let all = [
            "2.2.0", "3.0.1", "3.0.7", "3.1.2", "3.1.5", "4.0.1", "5.1.0",
        ];
        assert_eq!(chosen("3.0.0", "Disable", &all), "");
        assert_eq!(chosen("3.0.1", "Disable", &all), "3.0.1");
        assert_eq!(chosen("3.0.0", "LatestPatch", &all), "3.0.7");
        assert_eq!(chosen("3.0.0", "Minor", &all), "3.0.7");
        assert_eq!(chosen("3.0.8", "Minor", &all), "3.1.5");
        assert_eq!(chosen("3.0.0", "LatestMinor", &all), "3.1.5");
        assert_eq!(chosen("3.2.0", "Major", &all), "4.0.1");
        assert_eq!(chosen("3.0.0", "LatestMajor", &all), "5.1.0");
        assert_eq!(chosen("6.0.0", "LatestMajor", &all), "");
    }

    /// The document's table of two references to one framework.
    #[test]
    fn asked_for_twice() {
        let both = |a: (&str, &str), b: (&str, &str)| wanted(a.0, a.1).with(&wanted(b.0, b.1));
        assert_eq!(
            both(("2.1.0", "Minor"), ("2.2.0", "Major")),
            Some(wanted("2.2.0", "Minor"))
        );
        assert_eq!(both(("2.1.0", "Minor"), ("3.0.0", "Minor")), None);
        assert_eq!(
            both(("2.1.0", "LatestMajor"), ("3.0.0", "Minor")),
            Some(wanted("3.0.0", "LatestMinor"))
        );
        let exact = both(("2.1.0", "LatestMajor"), ("3.1.2", "Disable")).unwrap();
        assert_eq!((exact.range, exact.highest), (Range::Exact, true));
    }
}
