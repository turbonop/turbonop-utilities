//! Which CPU code is decoded for: its [`Features`], from a [`CpuModel`] or
//! named one by one.
//!
//! Every instruction form in the opcode tables belongs to one of Intel
//! XED's ISA sets ([`IsaSet`]; a few sets are this crate's own, for
//! instructions XED doesn't have), and each set needs features: any one of
//! a few lists of them, all of whose features the CPU must have. A form
//! whose set the features don't allow decodes as
//! [`DecodeError::Unsupported`](crate::DecodeError::Unsupported), or as
//! what the same bytes are on that CPU when they are something else there
//! (`0F 05` is `loadall286` on an 80286).

use crate::tables::{
    ALL_FEATURES, CPU_MODEL_DESCRIPTIONS, CPU_MODEL_FEATURES, CPU_MODEL_NAMES, CPU_MODELS,
    DEFAULT_FEATURES, FEATURE_CLOSURE, FEATURE_NAMES, FEATURE_WORDS, FEATURES,
    ISA_SET_ALTERNATIVES, ISA_SET_NAMES, ISA_SET_WORDS, ISA_SETS,
};
pub use crate::tables::{CpuModel, Feature, IsaSet};

/// A set of [`Feature`]s: what a CPU has.
///
/// The default is every feature but those whose instructions take
/// encodings that others decode as (the 8086's aliases and `pop cs`, the
/// 80286's and 80386's `loadall`, `umov`, short `ud0`, the early 80486's
/// `cmpxchg`, Cyrix's instructions, VIA PadLock): it decodes what this
/// crate decoded before it knew CPUs, and what `dumpbin` does.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Features([u64; FEATURE_WORDS]);

impl Default for Features {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl core::fmt::Debug for Features {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_set()
            .entries(self.iter().map(Feature::name))
            .finish()
    }
}

impl Features {
    /// The default features ([`Features::default`], in a `const`).
    pub const DEFAULT: Self = Self(DEFAULT_FEATURES);

    /// No features: the 8086's instructions without its aliases.
    pub const fn none() -> Self {
        Self([0; FEATURE_WORDS])
    }

    /// Every feature, including those the default leaves off (where two
    /// forms take the same encoding, the default's is decoded).
    pub const fn all() -> Self {
        Self(ALL_FEATURES)
    }

    /// The features of a CPU model.
    pub fn of_model(model: CpuModel) -> Self {
        Self(CPU_MODEL_FEATURES[model as usize])
    }

    /// These features and `feature`, and what it implies.
    #[must_use]
    pub fn with(mut self, feature: Feature) -> Self {
        for (a, b) in self.0.iter_mut().zip(FEATURE_CLOSURE[feature as usize]) {
            *a |= b;
        }
        self
    }

    /// These features without `feature`, and without those that imply it.
    #[must_use]
    pub fn without(mut self, feature: Feature) -> Self {
        for f in FEATURES {
            if Self(FEATURE_CLOSURE[f as usize]).contains(feature) {
                let i = f as usize;
                self.0[i / 64] &= !(1 << (i % 64));
            }
        }
        self
    }

    /// Whether `feature` is in the set.
    #[inline]
    pub fn contains(&self, feature: Feature) -> bool {
        let i = feature as usize;
        self.0[i / 64] >> (i % 64) & 1 != 0
    }

    /// Whether every feature of `other` is in the set.
    pub fn contains_all(&self, other: &Features) -> bool {
        self.0.iter().zip(&other.0).all(|(a, b)| a & b == *b)
    }

    /// The features in the set, in [`Feature`] order.
    pub fn iter(&self) -> impl Iterator<Item = Feature> + use<> {
        let set = *self;
        FEATURES.into_iter().filter(move |&f| set.contains(f))
    }

    /// Whether an instruction of ISA set `set` decodes with these
    /// features.
    pub fn supports(&self, set: IsaSet) -> bool {
        ISA_SET_ALTERNATIVES[set as usize]
            .iter()
            .any(|alt| self.0.iter().zip(alt).all(|(a, b)| a & b == *b))
    }

    /// Parses a feature list, as on a command line: an optional CPU model
    /// first (else the default features; `none` for none, `all` for all),
    /// then features to add (`avx2` or `+avx2`) or take away (`-avx2`), or
    /// models whose features to add (`pentium4,via`), separated by commas
    /// or spaces.
    ///
    /// # Errors
    ///
    /// The first name that is neither a model (in first place) nor a
    /// feature.
    pub fn parse(text: &str) -> Result<Self, UnknownName<'_>> {
        let mut words = text
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|w| !w.is_empty())
            .peekable();
        let mut set = Self::default();
        if let Some(&first) = words.peek() {
            if first == "none" {
                set = Self::none();
                words.next();
            } else if first == "all" {
                set = Self::all();
                words.next();
            } else if let Some(model) = CpuModel::from_name(first) {
                set = Self::of_model(model);
                words.next();
            }
        }
        for word in words {
            if let Some(model) = CpuModel::from_name(word) {
                // (A later model adds its features: `pentium4,via`.)
                set = Self(core::array::from_fn(|i| set.0[i] | model.features().0[i]));
                continue;
            }
            let (remove, name) = match word.strip_prefix('-') {
                Some(n) => (true, n),
                None => (false, word.strip_prefix('+').unwrap_or(word)),
            };
            let feature = Feature::from_name(name).ok_or(UnknownName(word))?;
            set = if remove {
                set.without(feature)
            } else {
                set.with(feature)
            };
        }
        Ok(set)
    }

    /// The ISA sets these features allow, as a bit set (by `IsaSet`).
    pub(crate) fn isa_sets(&self) -> [u64; ISA_SET_WORDS] {
        let mut out = [0u64; ISA_SET_WORDS];
        for s in ISA_SETS {
            if self.supports(s) {
                let i = s as usize;
                out[i / 64] |= 1 << (i % 64);
            }
        }
        out
    }
}

/// A name [`Features::parse`] doesn't know.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnknownName<'a>(pub &'a str);

impl core::fmt::Display for UnknownName<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "unknown x86 CPU feature '{}'", self.0)
    }
}

impl core::error::Error for UnknownName<'_> {}

impl Feature {
    /// How many features there are.
    pub const COUNT: usize = FEATURES.len();

    /// Its name (LLVM's where LLVM has one, else XED's CPUID name).
    pub fn name(self) -> &'static str {
        FEATURE_NAMES[self as usize]
    }

    /// The feature named `name`.
    pub fn from_name(name: &str) -> Option<Self> {
        FEATURE_NAMES
            .iter()
            .position(|&n| n == name)
            .map(|i| FEATURES[i])
    }

    /// Every feature.
    pub fn all() -> impl Iterator<Item = Feature> {
        FEATURES.into_iter()
    }
}

impl IsaSet {
    /// How many ISA sets there are.
    pub const COUNT: usize = ISA_SETS.len();

    /// Its name, as XED names it (without `XED_ISA_SET_`).
    pub fn name(self) -> &'static str {
        ISA_SET_NAMES[self as usize]
    }

    /// The ISA set named `name`.
    pub fn from_name(name: &str) -> Option<Self> {
        ISA_SET_NAMES
            .iter()
            .position(|&n| n == name)
            .map(|i| ISA_SETS[i])
    }

    /// Every ISA set.
    pub fn all() -> impl Iterator<Item = IsaSet> {
        ISA_SETS.into_iter()
    }

    pub(crate) fn from_index(i: u16) -> Self {
        ISA_SETS[usize::from(i)]
    }
}

impl CpuModel {
    /// How many models there are.
    pub const COUNT: usize = CPU_MODELS.len();

    /// Its name (`80286`, `x86-64-v3`, `skylake-server`).
    pub fn name(self) -> &'static str {
        CPU_MODEL_NAMES[self as usize]
    }

    /// What it is.
    pub fn description(self) -> &'static str {
        CPU_MODEL_DESCRIPTIONS[self as usize]
    }

    /// The model named `name`.
    pub fn from_name(name: &str) -> Option<Self> {
        CPU_MODEL_NAMES
            .iter()
            .position(|&n| n == name)
            .map(|i| CPU_MODELS[i])
    }

    /// Its features.
    pub fn features(self) -> Features {
        Features::of_model(self)
    }

    /// Every model.
    pub fn all() -> impl Iterator<Item = CpuModel> {
        CPU_MODELS.into_iter()
    }
}
