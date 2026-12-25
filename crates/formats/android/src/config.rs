//! Which devices a resource's value is for: a configuration, as the
//! qualifiers of a resource's directory name it (`de`, `night-v31`,
//! `sw600dp-land`).

use std::fmt;

use turbonop_core::Result;

use crate::chunk::Chunk;

/// A configuration. What a table made by an older tool doesn't have is
/// zero, as is what a newer one doesn't ask of the device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Config {
    /// The mobile country code.
    pub country_code: u16,
    /// The mobile network code (0xFFFF: 0, asked for).
    pub network_code: u16,
    /// The language, packed.
    pub language: [u8; 2],
    /// The region, packed.
    pub region: [u8; 2],
    /// The script (`Latn`).
    pub script: [u8; 4],
    /// The variant.
    pub variant: [u8; 8],
    /// The numbering system (`latn`).
    pub numbering_system: [u8; 8],
    /// 1 portrait, 2 landscape, 3 square.
    pub orientation: u8,
    /// 1 none, 2 stylus, 3 finger.
    pub touchscreen: u8,
    /// Dots per inch (0xFFFE: any; 0xFFFF: not to be scaled).
    pub density: u16,
    /// 1 none, 2 QWERTY, 3 twelve keys.
    pub keyboard: u8,
    /// 1 none, 2 directional pad, 3 trackball, 4 wheel.
    pub navigation: u8,
    /// Whether the keyboard and the navigation are hidden.
    pub input_flags: u8,
    /// The grammatical gender of who is addressed.
    pub grammatical_inflection: u8,
    /// The screen's width and height in pixels.
    pub screen_size: (u16, u16),
    /// The least API level, and its minor version.
    pub sdk: (u16, u16),
    /// The screen's size, whether it is long, and the layout's direction.
    pub screen_layout: u8,
    /// Whether the screen is round.
    pub screen_layout_2: u8,
    /// Whether it has a wide gamut and a high dynamic range.
    pub color_mode: u8,
    /// The kind of device, and whether it is night.
    pub ui_mode: u8,
    /// The least of the screen's sides, in density-independent pixels.
    pub smallest_width: u16,
    /// The screen's width in them.
    pub width: u16,
    /// The screen's height in them.
    pub height: u16,
}

impl Config {
    /// The configuration at `at` of `chunk`, which says its own size.
    pub(crate) fn read(chunk: &Chunk<'_>, at: usize) -> Result<Self> {
        let what = "configuration";
        let size = chunk.u32(at, what)? as usize;
        let own = at
            .checked_add(size)
            .and_then(|end| chunk.data.get(at..end))
            .ok_or(chunk.truncated(at, what))?;
        let byte = |i: usize| own.get(i).copied().unwrap_or(0);
        let two = |i: usize| u16::from_le_bytes([byte(i), byte(i + 1)]);
        let four = |i: usize| std::array::from_fn(|k| byte(i + k));
        let eight = |i: usize| std::array::from_fn(|k| byte(i + k));
        Ok(Self {
            country_code: two(4),
            network_code: two(6),
            language: [byte(8), byte(9)],
            region: [byte(10), byte(11)],
            orientation: byte(12),
            touchscreen: byte(13),
            density: two(14),
            keyboard: byte(16),
            navigation: byte(17),
            input_flags: byte(18),
            grammatical_inflection: byte(19),
            screen_size: (two(20), two(22)),
            sdk: (two(24), two(26)),
            screen_layout: byte(28),
            ui_mode: byte(29),
            smallest_width: two(30),
            width: two(32),
            height: two(34),
            script: four(36),
            variant: eight(40),
            screen_layout_2: byte(48),
            color_mode: byte(49),
            numbering_system: eight(53),
        })
    }

    /// Whether it is for every device.
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// The locale (`de`, `pt-rBR`, `b+sr+Latn`), if it is for one.
    pub fn locale(&self) -> Option<String> {
        let language = unpacked(self.language, b'a');
        let region = unpacked(self.region, b'0');
        if language.is_empty() && region.is_empty() {
            return None;
        }
        let script = text(&self.script);
        let variant = text(&self.variant);
        let numbers = text(&self.numbering_system);
        if script.is_empty() && variant.is_empty() && numbers.is_empty() {
            return Some(match (language.is_empty(), region.is_empty()) {
                (false, true) => language,
                (true, _) => format!("r{region}"),
                (false, false) => format!("{language}-r{region}"),
            });
        }
        let mut out = format!("b+{language}");
        for part in [script, region, variant] {
            if !part.is_empty() {
                out.push('+');
                out.push_str(&part);
            }
        }
        if !numbers.is_empty() {
            out.push_str("+u+nu+");
            out.push_str(&numbers);
        }
        Some(out)
    }

    /// Sets the locale to `tag`, as BCP 47 writes it: `pt-BR`,
    /// `sr-Latn`, `de-DE-1901`, `ar-u-nu-latn`.
    pub(crate) fn set_locale(&mut self, tag: &str) {
        fn padded<const N: usize>(text: &str) -> [u8; N] {
            let mut bytes = text.bytes();
            std::array::from_fn(|_| bytes.next().unwrap_or(0))
        }
        let (tag, numbers) = tag.split_once("-u-nu-").unwrap_or((tag, ""));
        self.numbering_system = padded(numbers);
        let mut parts = tag.split('-');
        self.language = packed(parts.next().unwrap_or_default(), b'a');
        for part in parts {
            let is_number = part.bytes().all(|b| b.is_ascii_digit());
            match part.len() {
                2 => self.region = packed(part, b'0'),
                3 if is_number => self.region = packed(part, b'0'),
                4 if !part.starts_with(|c: char| c.is_ascii_digit()) => {
                    self.script = padded(part);
                }
                _ => self.variant = padded(part),
            }
        }
    }

    /// What it asks of a device, each as its qualifier.
    fn qualifiers(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.country_code != 0 {
            out.push(format!("mcc{}", self.country_code));
        }
        match self.network_code {
            0 => {}
            0xFFFF => out.push("mnc00".into()),
            code => out.push(format!("mnc{code:02}")),
        }
        out.extend(self.locale());
        one(
            &mut out,
            self.grammatical_inflection,
            &["neuter", "feminine", "masculine"],
        );
        one(&mut out, self.screen_layout >> 6, &["ldltr", "ldrtl"]);
        for (dp, letters) in [
            (self.smallest_width, "sw"),
            (self.width, "w"),
            (self.height, "h"),
        ] {
            if dp != 0 {
                out.push(format!("{letters}{dp}dp"));
            }
        }
        one(
            &mut out,
            self.screen_layout & 0xF,
            &["small", "normal", "large", "xlarge"],
        );
        one(
            &mut out,
            (self.screen_layout >> 4) & 3,
            &["notlong", "long"],
        );
        one(&mut out, self.screen_layout_2 & 3, &["notround", "round"]);
        one(&mut out, self.color_mode & 3, &["nowidecg", "widecg"]);
        one(&mut out, (self.color_mode >> 2) & 3, &["lowdr", "highdr"]);
        one(&mut out, self.orientation, &["port", "land", "square"]);
        one(
            &mut out,
            self.ui_mode & 0xF,
            &[
                "",
                "desk",
                "car",
                "television",
                "appliance",
                "watch",
                "vrheadset",
            ],
        );
        one(&mut out, (self.ui_mode >> 4) & 3, &["notnight", "night"]);
        let density = match self.density {
            0 => None,
            120 => Some("ldpi".to_string()),
            160 => Some("mdpi".to_string()),
            213 => Some("tvdpi".to_string()),
            240 => Some("hdpi".to_string()),
            320 => Some("xhdpi".to_string()),
            480 => Some("xxhdpi".to_string()),
            640 => Some("xxxhdpi".to_string()),
            0xFFFE => Some("anydpi".to_string()),
            0xFFFF => Some("nodpi".to_string()),
            dots => Some(format!("{dots}dpi")),
        };
        out.extend(density);
        one(&mut out, self.touchscreen, &["notouch", "stylus", "finger"]);
        one(
            &mut out,
            self.input_flags & 3,
            &["keysexposed", "keyshidden", "keyssoft"],
        );
        one(&mut out, self.keyboard, &["nokeys", "qwerty", "12key"]);
        one(
            &mut out,
            (self.input_flags >> 2) & 3,
            &["navexposed", "navhidden"],
        );
        one(
            &mut out,
            self.navigation,
            &["nonav", "dpad", "trackball", "wheel"],
        );
        if self.screen_size != (0, 0) {
            let (width, height) = self.screen_size;
            out.push(format!("{width}x{height}"));
        }
        match self.sdk {
            (0, 0) => {}
            (sdk, 0) => out.push(format!("v{sdk}")),
            (sdk, minor) => out.push(format!("v{sdk}.{minor}")),
        }
        out
    }
}

/// Its qualifiers, in the order Android wants them; nothing, for every
/// device.
impl fmt::Display for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.qualifiers().join("-"))
    }
}

/// Adds what `value` is, counted from one (zero is any), if it has a name.
fn one(out: &mut Vec<String>, value: u8, names: &[&str]) {
    let Some(at) = usize::from(value).checked_sub(1) else {
        return;
    };
    match names.get(at) {
        Some(&"") => {}
        Some(name) => out.push((*name).to_string()),
        None => out.push(format!("[unknown {value}]")),
    }
}

/// Text of at most so many letters, ended by a zero if it has fewer.
fn text(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// A language or region: two letters, or three packed in five bits each,
/// from `base`.
fn unpacked(packed: [u8; 2], base: u8) -> String {
    let [low, high] = packed;
    if low & 0x80 == 0 {
        return text(&packed);
    }
    [
        high & 0x1F,
        ((high & 0xE0) >> 5) | ((low & 0x03) << 3),
        (low & 0x7C) >> 2,
    ]
    .map(|v| char::from(base + v))
    .iter()
    .collect()
}

/// [`unpacked`]'s other way.
fn packed(text: &str, base: u8) -> [u8; 2] {
    match *text.as_bytes() {
        [a, b] => [a, b],
        [a, b, c] => {
            let [a, b, c] = [a, b, c].map(|v| v.wrapping_sub(base) & 0x1F);
            [0x80 | c << 2 | b >> 3, (b & 7) << 5 | a]
        }
        _ => [0; 2],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `aapt2` doesn't write: a numbering system, a minor version, and
    /// what isn't known.
    #[test]
    fn rare_qualifiers() {
        let numbers = Config {
            language: *b"ar",
            numbering_system: *b"latn\0\0\0\0",
            ..Config::default()
        };
        assert_eq!(numbers.to_string(), "b+ar+u+nu+latn");
        let other = Config {
            orientation: 9,
            sdk: (36, 1),
            ..Config::default()
        };
        assert_eq!(other.to_string(), "[unknown 9]-v36.1");
        assert!(Config::default().is_default() && Config::default().to_string().is_empty());
    }
}
