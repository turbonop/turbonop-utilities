//! An option as it was given, and what to report of its value.

use super::super::problem::OptionProblem;
use super::super::values::yes_no;
use crate::args::Arg;
use crate::diagnostic::Code;
use crate::options::{LinkOption, ValueRule};

/// An option as it was given.
pub(super) struct Given<'a> {
    /// Which option.
    pub(super) option: LinkOption,
    /// Its value, if it has one and takes one.
    pub(super) value: Option<&'a str>,
    /// The word that gives it.
    arg: &'a Arg,
    /// Where what is wrong with it goes.
    problems: &'a mut Vec<OptionProblem>,
}

impl<'a> Given<'a> {
    /// `option`, as `arg` gives it, its `value` checked as link.exe checks it
    /// by the option's kind, before the option's own checks: none where one
    /// is wanted, or an empty one (`/X:`), LNK1146; one where none is taken,
    /// LNK4056, the option taken. `None` if it isn't to be applied.
    pub(super) fn new(
        option: LinkOption,
        value: Option<&'a str>,
        arg: &'a Arg,
        problems: &'a mut Vec<OptionProblem>,
    ) -> Option<Self> {
        let rule = option.value_rule();
        let mut given = Self {
            option,
            value,
            arg,
            problems,
        };
        let missing = match value {
            None => matches!(rule, ValueRule::Needed | ValueRule::NeededUnused),
            Some(v) => v.is_empty() && rule != ValueRule::MayBeEmpty,
        };
        if missing {
            given.missing();
            return None;
        }
        if matches!(rule, ValueRule::Never | ValueRule::NeededUnused) {
            given.no_value();
            given.value = None;
        }
        let refused = |v: &str| rule == ValueRule::OnlyNo && !v.eq_ignore_ascii_case("no");
        if given.value.is_some_and(refused) {
            given.bad();
            return None;
        }
        Some(given)
    }

    /// The option as it was given, its `/` and value included.
    pub(super) fn text(&self) -> String {
        self.arg.to_string()
    }

    /// The option's name, in capitals.
    pub(super) fn name(&self) -> String {
        self.option.name().to_ascii_uppercase()
    }

    /// Reports `problem`.
    pub(super) fn push(&mut self, problem: OptionProblem) {
        self.problems.push(problem);
    }

    /// It has no value, and needs one: LNK1146.
    pub(super) fn missing(&mut self) {
        self.push(OptionProblem::Missing(self.text()));
    }

    /// A value link.exe can't read: LNK1117, the option as given without its
    /// `/`.
    pub(super) fn bad(&mut self) {
        self.push(OptionProblem::error(
            Code::OPTION_SYNTAX,
            format!(
                "syntax error in option '{}'",
                self.text().trim_start_matches(['/', '-'])
            ),
        ));
    }

    /// A number link.exe can't read: LNK1147, the option as given.
    pub(super) fn bad_number(&mut self) {
        self.push(OptionProblem::error(
            Code::BAD_NUMBER,
            format!("not a number this option can take: '{}'", self.text()),
        ));
    }

    /// More after its value: LNK4056.
    pub(super) fn extra(&mut self) {
        self.push(OptionProblem::warning(
            Code::EXTRA_VALUES,
            format!(
                "more values than needed, the rest unused, for option '{}'",
                self.text()
            ),
        ));
    }

    /// It takes no value: LNK4056 if it has one, the value ignored.
    pub(super) fn no_value(&mut self) {
        if self.value.is_some() {
            self.extra();
        }
    }

    /// Its value, or LNK1146.
    pub(super) fn need(&mut self) -> Option<String> {
        let value = self.value.filter(|v| !v.is_empty());
        if value.is_none() {
            self.missing();
        }
        value.map(str::to_owned)
    }

    /// Sets `field` as the value has it: nothing, or `NO`.
    pub(super) fn flag<T: From<bool>>(&mut self, field: &mut T) {
        match yes_no(self.value) {
            Some(b) => *field = b.into(),
            None => self.bad(),
        }
    }

    /// Its value up to a `,`, and whether there is one: what follows is
    /// ignored.
    pub(super) fn first(&self) -> (&'a str, bool) {
        let value = self.value.unwrap_or_default();
        let first = value.split_once(',');
        first.map_or((value, false), |(first, _)| (first, true))
    }
}
