//! How long each stage of a run took, for `--stats`.

use std::time::{Duration, Instant};

/// The time at the start of a run and at the end of each stage so far.
pub struct Clock {
    start: Instant,
    last: Instant,
    laps: Vec<(&'static str, Duration)>,
}

impl Clock {
    /// A clock started now.
    pub fn new() -> Clock {
        let now = Instant::now();
        Clock {
            start: now,
            last: now,
            laps: Vec::new(),
        }
    }

    /// Notes that `stage` is done.
    pub fn lap(&mut self, stage: &'static str) {
        let now = Instant::now();
        self.laps.push((stage, now - self.last));
        self.last = now;
    }

    /// The stages' times, as `--stats` prints them.
    pub fn report(&self) -> String {
        let mut s = format!(
            "turbonop-lib: {:.3} s:",
            (self.last - self.start).as_secs_f64()
        );
        for (stage, d) in &self.laps {
            s.push_str(&format!(" {stage} {:.3}", d.as_secs_f64()));
        }
        s
    }
}
