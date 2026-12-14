//! The fuzzer: seeded sequences of edits to a generated program; at each
//! step, its changed sources compiled, an incremental link and a full link
//! of the same objects, and the two compared for equivalence. Sequences run
//! side by side (one per pair of cores: each step's compile and links use
//! a few). A failing sequence is kept, and shrunk to the fewest edits that
//! still fail: a plan (`plan.txt`) that `fuzz --replay` runs again.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use crate::project::{Edit, Project, Random};
use crate::verdict::{self, Omissions};

pub struct Settings {
    /// The first sequence's seed; the others', the next ones.
    pub seed: u64,
    pub sequences: usize,
    pub steps: usize,
    /// Translation units the program starts with.
    pub units: usize,
    /// How many of them are archived in static libraries (one or two)
    /// instead of linked as objects of their own.
    pub library_units: usize,
    /// The librarian that archives them (lib.exe).
    pub librarian: PathBuf,
    /// How a library is updated when a member is compiled again.
    pub library_update: LibraryUpdate,
    /// Whether the units use a precompiled header, and where its object is.
    pub pch: Pch,
    /// Where each sequence works (`seq-<seed>`), and failures are kept.
    pub work: PathBuf,
    /// The full link's linker.
    pub linker: PathBuf,
    /// The incremental link's.
    pub incremental_linker: PathBuf,
    /// More options for the incremental link (`/TURBONOP:incremental`).
    pub incremental_options: Vec<String>,
    /// More options for the compiler (`/Gy`, say: each function its own
    /// section, as most debug builds have it through `/ZI`).
    pub compile_options: Vec<String>,
    /// More options for both links (`/OPT:REF`, say).
    pub link_options: Vec<String>,
    pub omissions: Omissions,
    /// Sequences run at once.
    pub jobs: usize,
    /// Whether a failing sequence is shrunk.
    pub shrink: bool,
    /// A worker's: where it writes its one sequence's outcome (see
    /// [`run`]).
    pub worker_out: Option<PathBuf>,
    /// The command line a worker is started with (but for its seed, its
    /// one sequence, and where it writes).
    pub worker_args: Vec<String>,
}

/// Whether the units use a precompiled header (`shared.h`, through
/// `pch.cpp`: `/Yc` for it, `/Yu` for every unit), and where its object
/// (`pch.obj`, whose `.debug$P` the units' types begin with) goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pch {
    /// No precompiled header.
    None,
    /// Its object linked as one of the objects.
    Object,
    /// Its object the first library's first member, as LLVM's builds put
    /// theirs (an object of its own when there's no library).
    Library,
}

impl Pch {
    pub fn parse(s: &str) -> Option<Pch> {
        match s {
            "none" => Some(Pch::None),
            "object" => Some(Pch::Object),
            "library" => Some(Pch::Library),
            _ => None,
        }
    }
}

/// How a library is updated when a member is compiled again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LibraryUpdate {
    /// Made again from all its members, in their order (what MSBuild's and
    /// CMake's builds run): the members' order kept.
    Rebuild,
    /// The members compiled again given to the librarian with the library
    /// (`lib /OUT:l1.lib l1.lib u3.obj`, a makefile's way): lib.exe takes
    /// the old member out and puts the new one at the end, so the members'
    /// order changes.
    Replace,
}

impl LibraryUpdate {
    pub fn parse(s: &str) -> Option<LibraryUpdate> {
        match s {
            "rebuild" => Some(LibraryUpdate::Rebuild),
            "replace" => Some(LibraryUpdate::Replace),
            _ => None,
        }
    }
}

/// A sequence of edits, replayable: the program's seed, and each step's
/// edit with a seed of its own (so that with steps removed, each other
/// still makes its own choices).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub seed: u64,
    pub units: usize,
    /// How many of the units start in static libraries.
    pub library_units: usize,
    pub steps: Vec<(Edit, u64)>,
}

impl Plan {
    pub fn random(seed: u64, units: usize, library_units: usize, steps: usize) -> Plan {
        let mut r = Random::new(seed ^ 0x5EED_5EED_5EED_5EED);
        Plan {
            seed,
            units,
            library_units,
            steps: (0..steps).map(|_| (Edit::pick(&mut r), r.next())).collect(),
        }
    }

    /// As text: `seed N`, `units N`, `library-units N`, then an edit and
    /// its seed a line.
    pub fn text(&self) -> String {
        let mut s = format!(
            "seed {}\nunits {}\nlibrary-units {}\n",
            self.seed, self.units, self.library_units
        );
        for (e, seed) in &self.steps {
            s.push_str(&format!("{} {seed}\n", e.name()));
        }
        s
    }

    pub fn parse(text: &str) -> Result<Plan, String> {
        let mut p = Plan {
            seed: 0,
            units: 0,
            library_units: 0,
            steps: Vec::new(),
        };
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let bad = || format!("plan line {}: {line}", n + 1);
            let (k, v) = line.split_once(' ').ok_or_else(bad)?;
            let v: u64 = v.trim().parse().map_err(|_| bad())?;
            match k {
                "seed" => p.seed = v,
                "units" => p.units = usize::try_from(v).map_err(|_| bad())?,
                "library-units" => p.library_units = usize::try_from(v).map_err(|_| bad())?,
                _ => p.steps.push((Edit::from_name(k).ok_or_else(bad)?, v)),
            }
        }
        Ok(p)
    }
}

/// What turbonop-link says a relink pinned to the last link would do:
/// contributions the same, in their room, overflowed, added, removed; and
/// why it would link in full, if it would.
type RelinkPlan = ([u64; 5], Vec<String>);

/// What an incremental link says: why it linked in full (if it says),
/// its relink plan, and its objects' types against the last link's (the
/// same, changed, new).
type LinkSays = (
    Option<String>,
    Option<RelinkPlan>,
    Option<[u64; 3]>,
    Option<Result<(), String>>,
    Option<(u64, Option<String>, Option<String>)>,
    Option<String>,
    Option<String>,
);

/// One step's outcome.
struct Step {
    edit: Edit,
    compiled: usize,
    /// Library members the edit changed: compiled again (and replaced in
    /// their library) or removed.
    library_members: usize,
    incremental: f64,
    full: f64,

    /// Why the incremental linker linked in full, if it says.
    fell_back: Option<String>,
    /// See [`RelinkPlan`].
    plan: Option<RelinkPlan>,
    /// What turbonop-link says of the objects' types against the last
    /// link's: the same, changed, new.
    types: Option<[u64; 3]>,
    /// Whether turbonop-link says a patch relink could have done it (or
    /// why not).
    patch: Option<Result<(), String>>,
}

/// A plan's run: its steps, and its first failing step's (its number, the
/// report).
struct Run {
    steps: Vec<Step>,
    log: Vec<String>,
    failure: Option<(usize, String)>,
    /// How many sections a patch relocated, checked against the link's.
    patch_checked: u64,
    /// Each patched image: how it compares with the link's.
    patched: Vec<String>,
}

/// A sequence's outcome: its steps, and the first failure.
struct Outcome {
    seed: u64,
    steps: Vec<Step>,
    failure: Option<String>,
    /// See [`Run::patch_checked`] and [`Run::patched`].
    patch_checked: u64,
    patched: Vec<String>,
}

/// Runs the sequences; returns whether all were equivalent throughout.
///
/// Each sequence runs in a worker process of its own (this program again,
/// `--worker-out` the file it writes its outcome to): Rust's standard
/// library starts one child process at a time in a process (a lock keeps
/// another spawn's pipes from being inherited), and Windows takes up to a
/// second to start a program it hasn't seen before, as each step's linked
/// images are; in one process, one such start held up every sequence.
pub fn run(s: &Settings) -> Result<bool, String> {
    std::fs::create_dir_all(&s.work).map_err(|e| format!("{}: {e}", s.work.display()))?;
    if let Some(out) = &s.worker_out {
        let o = sequence(s, &Plan::random(s.seed, s.units, s.library_units, s.steps));
        std::fs::write(out, encode_outcome(&o)).map_err(|e| format!("{}: {e}", out.display()))?;
        return Ok(o.failure.is_none());
    }
    let exe = std::env::current_exe().map_err(|e| format!("this program's path: {e}"))?;
    let seeds: Vec<u64> = (0..s.sequences as u64).map(|i| s.seed + i).collect();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let outcomes = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..s.jobs.clamp(1, seeds.len().max(1)) {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(&seed) = seeds.get(i) else { break };
                    let o = in_worker(s, &exe, seed);
                    if let Ok(mut v) = outcomes.lock() {
                        v.push(o);
                    }
                }
            });
        }
    });
    let mut outcomes = outcomes.into_inner().map_err(|_| "a sequence panicked")?;
    outcomes.sort_by_key(|o| o.seed);
    Ok(summarize(&outcomes))
}

/// A process's exit status as a failure's message gives it: its code in
/// hexadecimal (an NTSTATUS, such as 0xc0000142, a DLL that failed to
/// initialize, says why a process never ran).
fn exit_status(status: std::process::ExitStatus) -> String {
    match status.code() {
        Some(c) => format!("exit code {c:#x}"),
        None => "no exit code".to_owned(),
    }
}

/// Sequence `seed` run by a worker process (see [`run`]); its outcome, or
/// a failure saying why the worker gave none.
fn in_worker(s: &Settings, exe: &Path, seed: u64) -> Outcome {
    let out = s.work.join(format!("seq-{seed}.outcome"));
    let _ = std::fs::remove_file(&out);
    let ran = Command::new(exe)
        .args(&s.worker_args)
        .args([
            "--seed",
            &seed.to_string(),
            "--sequences",
            "1",
            "--jobs",
            "1",
        ])
        .arg("--worker-out")
        .arg(&out)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .output();
    let failed = |why: String| Outcome {
        seed,
        steps: Vec::new(),
        failure: Some(why),
        patch_checked: 0,
        patched: Vec::new(),
    };
    let o = match ran {
        Ok(o) => o,
        Err(e) => return failed(format!("its worker didn't start: {e}")),
    };
    match std::fs::read_to_string(&out)
        .ok()
        .and_then(|t| decode_outcome(&t))
    {
        Some(outcome) => outcome,
        None => failed(format!(
            "its worker gave no outcome ({}): {}",
            o.status,
            String::from_utf8_lossy(&o.stderr).trim()
        )),
    }
}

/// `text` with tabs, line ends and backslashes escaped: one field of a
/// line.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out
}

/// What [`escape`] escaped, as it was.
fn unescape(field: &str) -> String {
    let mut out = String::with_capacity(field.len());
    let mut chars = field.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some(other) => out.push(other),
            None => {}
        }
    }
    out
}

/// A sequence's outcome as text, a worker's to its parent: a line each, a
/// kind and its tab-separated fields; a step's lines after its `step`.
fn encode_outcome(o: &Outcome) -> String {
    use std::fmt::Write as _;
    let mut t = String::new();
    let _ = writeln!(t, "seed\t{}", o.seed);
    let _ = writeln!(t, "checked\t{}", o.patch_checked);
    if let Some(f) = &o.failure {
        let _ = writeln!(t, "failure\t{}", escape(f));
    }
    for p in &o.patched {
        let _ = writeln!(t, "patched\t{}", escape(p));
    }
    for step in &o.steps {
        let _ = writeln!(
            t,
            "step\t{}\t{}\t{}\t{}\t{}",
            step.edit.name(),
            step.compiled,
            step.library_members,
            step.incremental.to_bits(),
            step.full.to_bits()
        );
        if let Some(f) = &step.fell_back {
            let _ = writeln!(t, "fell-back\t{}", escape(f));
        }
        if let Some((counts, why)) = &step.plan {
            let _ = write!(t, "plan");
            for n in counts {
                let _ = write!(t, "\t{n}");
            }
            for w in why {
                let _ = write!(t, "\t{}", escape(w));
            }
            t.push('\n');
        }
        if let Some([same, changed, new]) = step.types {
            let _ = writeln!(t, "types\t{same}\t{changed}\t{new}");
        }
        match &step.patch {
            Some(Ok(())) => t.push_str("patch\n"),
            Some(Err(why)) => {
                let _ = writeln!(t, "patch-not\t{}", escape(why));
            }
            None => {}
        }
    }
    t.push_str("end\n");
    t
}

/// What [`encode_outcome`] wrote; none if it isn't whole.
fn decode_outcome(text: &str) -> Option<Outcome> {
    let mut o = Outcome {
        seed: 0,
        steps: Vec::new(),
        failure: None,
        patch_checked: 0,
        patched: Vec::new(),
    };
    let mut ended = false;
    for line in text.lines() {
        let mut f = line.split('\t');
        let kind = f.next()?;
        match kind {
            "seed" => o.seed = f.next()?.parse().ok()?,
            "checked" => o.patch_checked = f.next()?.parse().ok()?,
            "failure" => o.failure = Some(unescape(f.next()?)),
            "patched" => o.patched.push(unescape(f.next()?)),
            "step" => o.steps.push(Step {
                edit: Edit::from_name(f.next()?)?,
                compiled: f.next()?.parse().ok()?,
                library_members: f.next()?.parse().ok()?,
                incremental: f64::from_bits(f.next()?.parse().ok()?),
                full: f64::from_bits(f.next()?.parse().ok()?),
                fell_back: None,
                plan: None,
                types: None,
                patch: None,
            }),
            "fell-back" => o.steps.last_mut()?.fell_back = Some(unescape(f.next()?)),
            "plan" => {
                let mut counts = [0u64; 5];
                for n in &mut counts {
                    *n = f.next()?.parse().ok()?;
                }
                o.steps.last_mut()?.plan = Some((counts, f.map(unescape).collect()));
            }
            "types" => {
                let mut v = [0u64; 3];
                for n in &mut v {
                    *n = f.next()?.parse().ok()?;
                }
                o.steps.last_mut()?.types = Some(v);
            }
            "patch" => o.steps.last_mut()?.patch = Some(Ok(())),
            "patch-not" => o.steps.last_mut()?.patch = Some(Err(unescape(f.next()?))),
            "end" => ended = true,
            _ => return None,
        }
    }
    ended.then_some(o)
}

/// Runs the plan in `file` once (a failure kept, and shrunk if asked).
pub fn replay(s: &Settings, file: &Path) -> Result<bool, String> {
    let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let plan = Plan::parse(&text)?;
    std::fs::create_dir_all(&s.work).map_err(|e| format!("{}: {e}", s.work.display()))?;
    Ok(summarize(&[sequence(s, &plan)]))
}

fn summarize(outcomes: &[Outcome]) -> bool {
    let steps: Vec<&Step> = outcomes.iter().flat_map(|o| &o.steps).collect();
    let failures: Vec<&Outcome> = outcomes.iter().filter(|o| o.failure.is_some()).collect();
    let mean = |f: &dyn Fn(&Step) -> f64| {
        if steps.is_empty() {
            0.0
        } else {
            steps.iter().map(|s| f(s)).sum::<f64>() / steps.len() as f64
        }
    };
    println!(
        "{} sequences, {} steps: {} failed; links {:.3} s incremental, {:.3} s full (means); {:.1} sources compiled a step",
        outcomes.len(),
        steps.len(),
        failures.len(),
        mean(&|s| s.incremental),
        mean(&|s| s.full),
        mean(&|s| s.compiled as f64)
    );
    let library_steps: Vec<&&Step> = steps.iter().filter(|s| s.library_members > 0).collect();
    println!(
        "{} steps changed a library member ({} members compiled again or removed)",
        library_steps.len(),
        library_steps
            .iter()
            .map(|s| s.library_members)
            .sum::<usize>()
    );
    // The fallbacks: how often each edit made the incremental linker link
    // in full, and why.
    let mut by_edit: std::collections::BTreeMap<&str, (usize, usize, usize)> = Default::default();
    let mut reasons: std::collections::BTreeMap<&str, usize> = Default::default();
    for s in &steps {
        let e = by_edit.entry(s.edit.name()).or_default();
        e.0 += 1;
        if matches!(s.patch, Some(Ok(()))) {
            e.2 += 1;
        }
        if let Some(r) = &s.fell_back {
            e.1 += 1;
            *reasons.entry(r.as_str()).or_default() += 1;
        }
    }
    println!("edits (steps, of them linked in full, of them a patch relink could do):");
    for (e, (n, full, patch)) in &by_edit {
        println!("  {e}: {n}, {full}, {patch}");
    }
    if !reasons.is_empty() {
        println!("why linked in full:");
        for (r, n) in &reasons {
            println!("  {n}: {r}");
        }
    }
    // What turbonop-link says a pinned relink would do.
    let plans: Vec<&RelinkPlan> = steps.iter().filter_map(|s| s.plan.as_ref()).collect();
    if !plans.is_empty() {
        let mut total = [0u64; 5];
        let mut why: std::collections::BTreeMap<&str, usize> = Default::default();
        for (n, w) in &plans {
            for (t, x) in total.iter_mut().zip(n) {
                *t += x;
            }
            for w in w {
                *why.entry(w.as_str()).or_default() += 1;
            }
        }
        println!(
            "a pinned relink, over {} relinks: {} contributions the same, {} in their room, {} overflowed, {} added, {} removed; {} would link in full",
            plans.len(),
            total[0],
            total[1],
            total[2],
            total[3],
            total[4],
            plans.iter().filter(|(_, w)| !w.is_empty()).count()
        );
        for (w, n) in &why {
            println!("  {n}: {w}");
        }
    }
    let patches: Vec<&Result<(), String>> = steps.iter().filter_map(|s| s.patch.as_ref()).collect();
    if !patches.is_empty() {
        let mut why: std::collections::BTreeMap<&str, usize> = Default::default();
        for w in patches.iter().filter_map(|p| p.as_ref().err()) {
            for w in w.split(" & ") {
                *why.entry(w).or_default() += 1;
            }
        }
        println!(
            "a patch relink, over {} relinks: could do {}; {} sections it relocated checked",
            patches.len(),
            patches.iter().filter(|p| p.is_ok()).count(),
            outcomes.iter().map(|o| o.patch_checked).sum::<u64>()
        );
        for (w, n) in &why {
            println!("  {n}: {w}");
        }
        let mut patched: std::collections::BTreeMap<&str, usize> = Default::default();
        for p in outcomes.iter().flat_map(|o| &o.patched) {
            *patched.entry(p.as_str()).or_default() += 1;
        }
        println!("the last images patched, against the links':");
        for (w, n) in &patched {
            println!("  {n}: {w}");
        }
    }
    let types: Vec<&[u64; 3]> = steps.iter().filter_map(|s| s.types.as_ref()).collect();
    if !types.is_empty() {
        let mut t = [0u64; 3];
        for x in &types {
            for (a, b) in t.iter_mut().zip(x.iter()) {
                *a += b;
            }
        }
        let all_same = types.iter().filter(|x| x[1] == 0 && x[2] == 0).count();
        println!(
            "objects' types, over {} relinks: {} the same, {} changed, {} new; in {all_same} relinks, every object's the same",
            types.len(),
            t[0],
            t[1],
            t[2]
        );
    }
    for o in &failures {
        println!("seed {}: {}", o.seed, o.failure.as_deref().unwrap_or(""));
    }
    failures.is_empty()
}

fn sequence(s: &Settings, plan: &Plan) -> Outcome {
    let dir = s.work.join(format!("seq-{}", plan.seed));
    let mut out = Outcome {
        seed: plan.seed,
        steps: Vec::new(),
        failure: None,
        patch_checked: 0,
        patched: Vec::new(),
    };
    match run_plan(s, plan, &dir) {
        Err(e) => out.failure = Some(e),
        Ok(run) => {
            out.steps = run.steps;
            out.patch_checked = run.patch_checked;
            out.patched = run.patched;
            if let Some((step, report)) = run.failure {
                // The plan to the failing step, and what it left.
                let failed = Plan {
                    steps: plan.steps[..step].to_vec(),
                    ..plan.clone()
                };
                let kept = keep_failure(s, &failed, step, &dir, &run.log, &report);
                let edit = if step == 0 {
                    "the first link"
                } else {
                    plan.steps[step - 1].0.name()
                };
                let mut message = match &kept {
                    Ok(k) => format!(
                        "step {step} ({edit}) not equivalent; kept in {}",
                        k.display()
                    ),
                    Err(e) => format!("step {step} ({edit}) not equivalent; not kept: {e}"),
                };
                if s.shrink
                    && step > 1
                    && let Ok(k) = &kept
                {
                    match shrink(s, &failed) {
                        Ok(min) => {
                            let _ = std::fs::write(k.join("minimal.txt"), min.text());
                            message.push_str(&format!(
                                "; shrunk to {} of {} edits (minimal.txt)",
                                min.steps.len(),
                                failed.steps.len()
                            ));
                        }
                        Err(e) => message.push_str(&format!("; not shrunk: {e}")),
                    }
                }
                out.failure = Some(message);
            }
        }
    }
    out
}

/// The fewest of `plan`'s edits, in its order, that still fail (any step
/// not equivalent): chunks removed, halving, then edits one by one.
/// A replay's outcome while shrinking: whether it still failed, and if so,
/// the steps to the failure.
type StillFails = Result<Option<Vec<(Edit, u64)>>, String>;

fn shrink(s: &Settings, plan: &Plan) -> Result<Plan, String> {
    let dir = s.work.join(format!("shrink-{}", plan.seed));
    let mut steps = plan.steps.clone();
    // Whether these steps still fail, replayed in `dir`; if so, the steps to
    // the failure.
    let fails = |steps: &[(Edit, u64)], dir: &Path| -> StillFails {
        let p = Plan {
            steps: steps.to_vec(),
            ..plan.clone()
        };
        Ok(run_plan(s, &p, dir)?
            .failure
            .map(|(step, _)| steps[..step].to_vec()))
    };
    // Each round's candidates (the steps without one chunk, from `at` on)
    // replayed at once, each in a directory of its own; the first that
    // still fails kept, as one at a time would find it, and the round goes
    // on from there.
    let mut chunk = (steps.len() / 2).max(1);
    loop {
        let mut at = 0;
        loop {
            let starts: Vec<usize> = (at..steps.len()).step_by(chunk).collect();
            if starts.is_empty() {
                break;
            }
            let results: Vec<StillFails> = std::thread::scope(|scope| {
                let handles: Vec<_> = starts
                    .iter()
                    .enumerate()
                    .map(|(k, &start)| {
                        let mut candidate = steps.clone();
                        candidate.drain(start..(start + chunk).min(steps.len()));
                        let dir = dir.join(k.to_string());
                        let fails = &fails;
                        scope.spawn(move || fails(&candidate, &dir))
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| {
                        h.join()
                            .unwrap_or_else(|_| Err("a shrinking replay panicked".to_owned()))
                    })
                    .collect()
            });
            let mut kept = None;
            for (k, r) in results.into_iter().enumerate() {
                if let Some(shorter) = r? {
                    kept = Some((starts[k], shorter));
                    break;
                }
            }
            match kept {
                Some((start, shorter)) => {
                    steps = shorter;
                    at = start;
                }
                None => break,
            }
        }
        if chunk == 1 {
            break;
        }
        chunk /= 2;
    }
    let _ = std::fs::remove_dir_all(&dir);
    Ok(Plan {
        steps,
        ..plan.clone()
    })
}

/// A PDB's type and id records (kind and contents), in index order; and
/// its `/names` strings, by offset.
type Records = (
    Vec<(u16, Vec<u8>)>,
    Vec<(u16, Vec<u8>)>,
    Vec<(u32, Vec<u8>)>,
);

/// The type and id records of the PDB at `path`.
fn pdb_records(path: &Path) -> Option<Records> {
    let data = std::fs::read(path).ok()?;
    let pdb = turbonop_pdb::Pdb::parse(&data).ok()?;
    let types = pdb
        .types()
        .ok()?
        .iter()
        .map(|(_, r)| (r.kind, r.data.to_vec()))
        .collect();
    let ids = pdb
        .ids()
        .ok()?
        .iter()
        .map(|(_, r)| (r.kind, r.data.to_vec()))
        .collect();
    let mut names: Vec<(u32, Vec<u8>)> = pdb
        .names()
        .map(|n| n.iter().map(|(o, s)| (o, s.to_vec())).collect())
        .unwrap_or_default();
    names.sort_unstable();
    Some((types, ids, names))
}

/// Why `now`'s records don't keep `last`'s indices (each of `last`'s
/// records where it was, the new ones after them), if they don't.
fn indices_not_kept(last: &Records, now: &Records) -> Option<String> {
    for (what, a, b) in [("type", &last.0, &now.0), ("id", &last.1, &now.1)] {
        if let Some(i) = a.iter().zip(b.iter()).position(|(x, y)| x != y) {
            return Some(format!(
                "the {what} record at {:#x} isn't the last link's",
                0x1000 + i
            ));
        }
        if b.len() < a.len() {
            return Some(format!(
                "{} {what} records of the last link's are gone",
                a.len() - b.len()
            ));
        }
    }
    let now_names: std::collections::HashMap<u32, &Vec<u8>> =
        now.2.iter().map(|(o, s)| (*o, s)).collect();
    if let Some((o, s)) = last.2.iter().find(|(o, s)| now_names.get(o) != Some(&s)) {
        return Some(format!(
            "the /names string at {o:#x} ({}) isn't where it was",
            String::from_utf8_lossy(s)
        ));
    }
    None
}

fn run_plan(s: &Settings, plan: &Plan, dir: &Path) -> Result<Run, String> {
    let io = |p: &Path, e: std::io::Error| format!("{}: {e}", p.display());
    if dir.exists() {
        std::fs::remove_dir_all(dir).map_err(|e| io(dir, e))?;
    }
    let (src, obj, lib, inc, full) = (
        dir.join("src"),
        dir.join("obj"),
        dir.join("lib"),
        dir.join("inc"),
        dir.join("full"),
    );
    for d in [&src, &obj, &lib, &inc, &full] {
        std::fs::create_dir_all(d).map_err(|e| io(d, e))?;
    }
    // (The libraries a lib.exe run in `obj` writes, by a path that doesn't
    // depend on the directory it's run in.)
    let lib = std::path::absolute(&lib).map_err(|e| io(&lib, e))?;
    let mut project = Project::new(&mut Random::new(plan.seed), plan.units);
    // (Chosen from a sequence of their own: the program the same as
    // without libraries.)
    project.put_in_libraries(
        &mut Random::new(plan.seed ^ 0x11B5_11B5_11B5_11B5),
        plan.library_units,
    );
    let mut last_members: Vec<Vec<u32>> = Vec::new();
    let mut run = Run {
        steps: Vec::new(),
        log: vec![format!(
            "seed {}: {} units, {} in libraries",
            plan.seed,
            project.units.len(),
            project.units.iter().filter(|u| u.library.is_some()).count()
        )],
        failure: None,
        patch_checked: 0,
        patched: Vec::new(),
    };
    // (turbonop-link's incremental layout keeps each type and id record's
    // index: the last link's records checked to be the new ones' first.)
    let check_indices = matches!(
        s.omissions,
        Omissions::TurbonopLink | Omissions::TurbonopLinkKept
    );
    let mut last_records: Option<Records> = None;
    // Step 0 links what was generated; each step after it, one edit.
    for step in 0..=plan.steps.len() {
        let edit = match step.checked_sub(1).map(|i| plan.steps[i]) {
            None => Edit::AddUnit,
            Some((e, seed)) => project.apply(e, &mut Random::new(seed)),
        };
        let (compiled, pch_compiled) =
            write_and_compile(&project, &src, &obj, &s.compile_options, s.pch)?;
        let members = project.libraries();
        // (The precompiled header's object in the first library, if it's
        // to be and there is one.)
        let pch_in_library =
            s.pch == Pch::Library && members.first().is_some_and(|m| !m.is_empty());
        let (libraries, library_members) = update_libraries(
            s,
            &members,
            &last_members,
            &compiled,
            (pch_in_library, pch_compiled),
            &obj,
            &lib,
        )?;
        last_members = members;
        let in_library: std::collections::HashSet<u32> =
            last_members.iter().flatten().copied().collect();
        let objects = objects(&obj, &in_library, pch_in_library)?;
        let compiled = compiled.len();
        let started = Instant::now();
        let incremental_options: Vec<String> = s
            .link_options
            .iter()
            .chain(&s.incremental_options)
            .cloned()
            .collect();
        let (fell_back, plan, types, patch, patch_differs, pdb_patch, patch_done) = link(
            &s.incremental_linker,
            &incremental_options,
            &objects,
            &libraries,
            &inc,
            true,
        )?;
        let incremental = started.elapsed().as_secs_f64();
        let started = Instant::now();
        link(
            &s.linker,
            &s.link_options,
            &objects,
            &libraries,
            &full,
            false,
        )?;
        let full_time = started.elapsed().as_secs_f64();
        run.log.push(format!(
            "step {step}: {} ({compiled} compiled{}; incremental {incremental:.3} s{}, full {full_time:.3} s)",
            edit.name(),
            if library_members > 0 {
                format!(", {library_members} library members")
            } else {
                String::new()
            },
            fell_back
                .as_ref()
                .map_or_else(String::new, |r| format!(", linked in full: {r}"))
        ));
        let (checked, patch_differs, patched) = patch_differs.unwrap_or((0, None, None));
        run.patch_checked += checked;
        run.patched.extend(patched);
        if let Some(p) = pdb_patch {
            run.patched.push(format!("the PDB: {p}"));
        }
        // (A patch relink done, or why not.)
        if let Some(l) = patch_done {
            run.patched.push(l);
        }
        if let Some(m) = patch_differs {
            run.failure = Some((step, format!("a patch relink would differ: {m}")));
            return Ok(run);
        }
        let v = verdict::compare(&full.join("p.exe"), &inc.join("p.exe"), s.omissions)?;
        run.steps.push(Step {
            edit,
            compiled,
            library_members: if step == 0 { 0 } else { library_members },
            incremental,
            full: full_time,
            fell_back: if step == 0 { None } else { fell_back },
            types: plan.as_ref().and(types),
            patch: plan.as_ref().and(patch),
            plan,
        });
        if !v.equivalent {
            run.failure = Some((step, v.text));
            return Ok(run);
        }
        // (And both images run, alike: a structurally equivalent image the
        // loader refuses, or that crashes, isn't one. The program's exit
        // code is a sum over every unit's code.)
        let ran = [
            run_image(&full.join("p.exe")),
            run_image(&inc.join("p.exe")),
        ];
        if ran[0] != ran[1] {
            run.failure = Some((
                step,
                format!(
                    "the images ran differently: the full link's {}, the incremental's {}
",
                    ran[0], ran[1]
                ),
            ));
            return Ok(run);
        }
        if check_indices {
            let now = pdb_records(&inc.join("p.pdb"));
            if let (Some(last), Some(now)) = (&last_records, &now)
                && let Some(why) = indices_not_kept(last, now)
            {
                run.failure = Some((step, format!("the incremental PDB's indices: {why}\n")));
                return Ok(run);
            }
            last_records = now;
        }
    }
    let _ = std::fs::write(dir.join("log.txt"), run.log.join("\n") + "\n");
    Ok(run)
}

/// Writes the sources whose text changed, and compiles the units among
/// them (all of them if the header changed); removes what was removed.
/// With a precompiled header (`pch`), `pch.cpp` compiled first (`/Yc`)
/// when the header changed, and the units with `/Yu`. Returns the units
/// compiled (their numbers; main is 0), and whether `pch.obj` was.
fn write_and_compile(
    p: &Project,
    src: &Path,
    obj: &Path,
    options: &[String],
    pch: Pch,
) -> Result<(std::collections::HashSet<u32>, bool), String> {
    let mut sources = p.sources();
    if pch != Pch::None {
        sources.push(("pch.cpp".to_owned(), "#include \"shared.h\"\n".to_owned()));
    }
    let mut changed_header = false;
    let mut compile = Vec::new();
    for (name, text) in &sources {
        let path = src.join(name);
        if std::fs::read_to_string(&path).ok().as_deref() == Some(text.as_str()) {
            continue;
        }
        std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
        if name.ends_with(".h") {
            changed_header = true;
        } else {
            compile.push(name.clone());
        }
    }
    if changed_header {
        compile = sources
            .iter()
            .filter(|(n, _)| n.ends_with(".cpp"))
            .map(|(n, _)| n.clone())
            .collect();
    }
    // (pch.cpp compiled apart, first.)
    compile.retain(|n| n != "pch.cpp");
    let pch_now = pch != Pch::None && (changed_header || !obj.join("pch.obj").exists());
    // What was removed: its source and object.
    let live: std::collections::HashSet<String> = sources.iter().map(|(n, _)| n.clone()).collect();
    for e in std::fs::read_dir(src)
        .map_err(|e| format!("{}: {e}", src.display()))?
        .flatten()
    {
        let name = e.file_name().to_string_lossy().into_owned();
        if !live.contains(&name) {
            let _ = std::fs::remove_file(e.path());
            let _ = std::fs::remove_file(obj.join(Path::new(&name).with_extension("obj")));
        }
    }
    let obj_abs = std::path::absolute(obj).map_err(|e| format!("{}: {e}", obj.display()))?;
    let pch_file = format!("/Fp{}", obj_abs.join("shared.pch").display());
    let cl = |files: &[String], extra: &[String]| -> Result<(), String> {
        let mut c = Command::new("cl");
        c.current_dir(src)
            .args([
                "/c", "/nologo", "/Od", "/Z7", "/RTC1", "/EHsc", "/MDd", "/Brepro", "/MP",
            ])
            .args(options)
            .args(extra)
            .arg(format!("/Fo{}\\", obj.display()))
            .args(files);
        // (Again if it fails: with hundreds of sequences at once, cl now and
        // then can't open its output or start its children. A source that
        // doesn't compile fails each time.)
        const TRIES: usize = 3;
        let mut o = c.output().map_err(|e| format!("cl: {e}"))?;
        for _ in 1..TRIES {
            if o.status.success() {
                break;
            }
            o = c.output().map_err(|e| format!("cl: {e}"))?;
        }
        if !o.status.success() {
            return Err(format!(
                "cl failed ({}): {}{}",
                exit_status(o.status),
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ));
        }
        Ok(())
    };
    if pch_now {
        cl(
            &["pch.cpp".to_owned()],
            &["/Ycshared.h".to_owned(), pch_file.clone()],
        )?;
    }
    if compile.is_empty() {
        return Ok((Default::default(), pch_now));
    }
    let uses: Vec<String> = if pch == Pch::None {
        Vec::new()
    } else {
        vec!["/Yushared.h".to_owned(), pch_file]
    };
    cl(&compile, &uses)?;
    Ok((
        compile.iter().map(|n| unit_number(Path::new(n))).collect(),
        pch_now,
    ))
}

/// The unit a source or object file is of (`u3.cpp`, `u3.obj`: 3); main's
/// is 0.
fn unit_number(p: &Path) -> u32 {
    p.file_stem()
        .and_then(|s| s.to_str()?.strip_prefix('u')?.parse().ok())
        .unwrap_or(0)
}

/// Brings the static libraries (`lib`\l1.lib, l2.lib) up to date with
/// `members` (each library's units, in order), against `last`'s: see
/// [`LibraryUpdate`] for a member compiled again; a library that lost a
/// member, or is new, made from scratch in its members' order; one with
/// none left removed. A library none of whose members changed is left
/// alone, its time too; both links see the same files throughout.
/// Returns the libraries to link, and how many members changed.
fn update_libraries(
    s: &Settings,
    members: &[Vec<u32>],
    last: &[Vec<u32>],
    compiled: &std::collections::HashSet<u32>,
    (pch_in_library, pch_compiled): (bool, bool),
    obj: &Path,
    lib: &Path,
) -> Result<(Vec<PathBuf>, usize), String> {
    let mut libraries = Vec::new();
    let mut changed = 0;
    for l in 0..members.len().max(last.len()) {
        let now = members.get(l).map_or(&[][..], Vec::as_slice);
        let before = last.get(l).map_or(&[][..], Vec::as_slice);
        let path = lib.join(format!("l{}.lib", l + 1));
        let removed = before.iter().filter(|u| !now.contains(u)).count();
        let replaced: Vec<u32> = now
            .iter()
            .copied()
            .filter(|u| compiled.contains(u))
            .collect();
        // (The first library's first member the precompiled header's
        // object, if it's to be.)
        let with_pch = l == 0 && pch_in_library;
        let pch_replaced = with_pch && pch_compiled;
        changed += removed + replaced.len() + usize::from(pch_replaced);
        if now.is_empty() {
            if path.exists() {
                std::fs::remove_file(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            }
            continue;
        }
        let names = |units: &[u32], pch: bool| {
            pch.then(|| "pch.obj".to_owned())
                .into_iter()
                .chain(units.iter().map(|u| format!("u{u}.obj")))
                .collect::<Vec<_>>()
        };
        let rebuild =
            s.library_update == LibraryUpdate::Rebuild && (!replaced.is_empty() || pch_replaced);
        if rebuild || removed > 0 || before.is_empty() || !path.exists() {
            if path.exists() {
                std::fs::remove_file(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            }
            archive(&s.librarian, obj, &path, None, &names(now, with_pch))?;
        } else if !replaced.is_empty() || pch_replaced {
            archive(
                &s.librarian,
                obj,
                &path,
                Some(&path),
                &names(&replaced, pch_replaced),
            )?;
        }
        libraries.push(path);
    }
    Ok((libraries, changed))
}

/// Runs the librarian in `obj` (members named by their file names alone,
/// so that a member replaced is found by its name): `out` written from
/// `from` (if any) and `objects`.
fn archive(
    librarian: &Path,
    obj: &Path,
    out: &Path,
    from: Option<&Path>,
    objects: &[String],
) -> Result<(), String> {
    let mut c = Command::new(librarian);
    c.current_dir(obj)
        .arg("/NOLOGO")
        .arg(format!("/OUT:{}", out.display()))
        .args(from)
        .args(objects);
    let o = c
        .output()
        .map_err(|e| format!("{}: {e}", librarian.display()))?;
    if !o.status.success() {
        return Err(format!(
            "{} failed ({}): {}{}",
            librarian.display(),
            exit_status(o.status),
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ));
    }
    Ok(())
}

/// The objects linked as themselves (not those of `in_library`, nor
/// `pch.obj` if it's in a library), sorted (main first, then the
/// precompiled header's, then the units by number: the same order for
/// both links).
fn objects(
    obj: &Path,
    in_library: &std::collections::HashSet<u32>,
    pch_in_library: bool,
) -> Result<Vec<PathBuf>, String> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(obj)
        .map_err(|e| format!("{}: {e}", obj.display()))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "obj"))
        .filter(|p| {
            if p.file_stem().is_some_and(|s| s == "pch") {
                !pch_in_library
            } else {
                !in_library.contains(&unit_number(p))
            }
        })
        .collect();
    let key = |p: &PathBuf| {
        let stem = p
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        (
            stem != "main",
            stem.trim_start_matches('u').parse::<u64>().unwrap_or(0),
        )
    };
    v.sort_by_key(key);
    Ok(v)
}

/// Links `objects`, then `libraries`, into `dir`\p.exe; incrementally, or
/// not. Returns, for an incremental link, why it linked in full if it says
/// so.
/// How the program at `image` ran: its exit code, or why it didn't run
/// (it couldn't start, or ran past a minute).
fn run_image(image: &Path) -> String {
    let mut child = match std::process::Command::new(image)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return format!("didn't start ({e})"),
    };
    let started = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return status.code().map_or_else(
                    || "ended without a code".to_owned(),
                    |c| format!("exit code {c:#x}"),
                );
            }
            Ok(None) if started.elapsed() > std::time::Duration::from_secs(60) => {
                let _ = child.kill();
                let _ = child.wait();
                return "ran past a minute".to_owned();
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(5)),
            Err(e) => return format!("couldn't be waited for ({e})"),
        }
    }
}

fn link(
    linker: &Path,
    options: &[String],
    objects: &[PathBuf],
    libraries: &[PathBuf],
    dir: &Path,
    incremental: bool,
) -> Result<LinkSays, String> {
    let mut c = Command::new(linker);
    c.args(["/nologo", "/DEBUG", "/SUBSYSTEM:CONSOLE"])
        .arg(if incremental {
            "/INCREMENTAL"
        } else {
            "/INCREMENTAL:NO"
        })
        .arg(format!("/OUT:{}", dir.join("p.exe").display()))
        .arg(format!("/PDB:{}", dir.join("p.pdb").display()))
        .args(objects)
        .args(libraries)
        .arg("kernel32.lib")
        .args(options);
    if incremental {
        c.arg("/VERBOSE:INCR");
    }
    let o = c
        .output()
        .map_err(|e| format!("{}: {e}", linker.display()))?;
    let text =
        String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    if !o.status.success() {
        return Err(format!(
            "{} failed ({}): {text}",
            linker.display(),
            exit_status(o.status)
        ));
    }
    Ok((
        fell_back(&text, dir),
        relink_plan(&text),
        relink_types(&text),
        relink_patch(&text),
        patch_check(&text),
        text.lines().find_map(|l| {
            l.trim()
                .strip_prefix("turbonop-link: incremental patch check, the PDB: ")
                .map(str::to_owned)
        }),
        text.lines().find_map(|l| {
            let l = l
                .trim()
                .strip_prefix("turbonop-link: incremental patch: ")?;
            if l.starts_with("done") {
                Some("a patch relink done".to_owned())
            } else {
                l.strip_prefix("not done: ").map(|w| {
                    format!(
                        "a patch relink not done: {}",
                        w.split(": ").last().unwrap_or(w)
                    )
                })
            }
        }),
    ))
}

/// turbonop-link's `incremental:` line: its counts, and why a relink would
/// link in full (the contribution it names reduced to its section's name).
fn relink_plan(text: &str) -> Option<RelinkPlan> {
    let line = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("turbonop-link: incremental: "))?;
    let (counts, why) = match line.split_once("; a relink would link in full: ") {
        Some((c, w)) => (c, Some(w)),
        None => (line, None),
    };
    let mut n = [0u64; 5];
    for (slot, part) in n.iter_mut().zip(counts.split(", ")) {
        *slot = part.split(' ').next()?.parse().ok()?;
    }
    // (Each reason, its contribution reduced to its section's name.)
    let reasons = why.map_or_else(Vec::new, |w| {
        w.split(" & ")
            .map(|w| match w.split_once(" changed size") {
                Some((id, _)) => format!("{} changed size", id.split('|').nth(1).unwrap_or(id)),
                None => match w.strip_suffix(" is new") {
                    Some(id) => format!("{} is new", id.split('|').nth(1).unwrap_or(id)),
                    None => w.to_owned(),
                },
            })
            .collect()
    });
    Some((n, reasons))
}

/// turbonop-link's `incremental patch check:` line: how many sections a
/// patch relocated, and the line, if it says one differs from what the link
/// wrote.
fn patch_check(text: &str) -> Option<(u64, Option<String>, Option<String>)> {
    let line = text.lines().find_map(|l| {
        l.trim()
            .strip_prefix("turbonop-link: incremental patch check: ")
    })?;
    let sections: u64 = line.split(' ').next()?.parse().ok()?;
    let mut differ: u64 = line.split(", ").nth(1)?.split(' ').next()?.parse().ok()?;
    // (Its debug sections relocated, apart: any that differ fail it too.)
    let (line_image, debug) = line.split_once("; debug sections: ").unwrap_or((line, ""));
    if let Some(d) = debug
        .split(", ")
        .nth(1)
        .and_then(|d| d.split(' ').next()?.parse::<u64>().ok())
    {
        differ += d;
    }
    // (The image patched: exact, or where it differs, by section.)
    if let Some(image) = line_image.split_once("; the image patched: ").map(|x| x.1) {
        let mut names: Vec<String> = image
            .split("; ")
            .skip(1)
            .filter_map(|r| r.split(" at ").next().map(str::to_owned))
            .collect();
        names.sort();
        names.dedup();
        let what = if image.starts_with("0 runs differ") {
            "exact".to_owned()
        } else if names.is_empty() {
            image.to_owned()
        } else {
            format!("differs in {}", names.join(", "))
        };
        return Some((sections, (differ > 0).then(|| line.to_owned()), Some(what)));
    }
    Some((sections, (differ > 0).then(|| line.to_owned()), None))
}

/// turbonop-link's `incremental patch:` line: whether a patch relink could
/// have done it, or why not.
fn relink_patch(text: &str) -> Option<Result<(), String>> {
    let line = text.lines().find_map(|l| {
        let l = l
            .trim()
            .strip_prefix("turbonop-link: incremental patch: ")?;
        (l == "yes" || l.starts_with("no: ")).then_some(l)
    })?;
    Some(match line.strip_prefix("no: ") {
        Some(why) => Err(why.to_owned()),
        None => Ok(()),
    })
}

/// turbonop-link's `incremental types:` line: objects whose types are the
/// same, changed, new.
fn relink_types(text: &str) -> Option<[u64; 3]> {
    let line = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("turbonop-link: incremental types: "))?;
    let mut n = [0u64; 3];
    for (slot, part) in n.iter_mut().zip(line.split(", ")) {
        *slot = part.split(' ').next()?.parse().ok()?;
    }
    Some(n)
}

/// Why the incremental linker linked in full, if it says.
fn fell_back(text: &str, dir: &Path) -> Option<String> {
    text.lines()
        .find(|l| l.contains("performing full link") || l.contains("full link"))
        .map(|l| {
            // (The reason, without the paths that name this sequence's.)
            let l = l.trim();
            let l = l.strip_prefix("LINK : ").unwrap_or(l);
            let dirs = [
                dir.display().to_string(),
                dir.parent()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
            ];
            dirs.iter().fold(l.to_owned(), |acc, d| {
                if d.is_empty() {
                    acc
                } else {
                    acc.replace(d.as_str(), "")
                }
            })
        })
}

/// Keeps a failing step's sources, objects and outputs, with its plan, the
/// log and the report, under `work`\failures.
fn keep_failure(
    s: &Settings,
    plan: &Plan,
    step: usize,
    dir: &Path,
    log: &[String],
    report: &str,
) -> Result<PathBuf, String> {
    let kept = s
        .work
        .join("failures")
        .join(format!("seed-{}-step-{step}", plan.seed));
    let _ = std::fs::remove_dir_all(&kept);
    copy_dir(dir, &kept).map_err(|e| format!("{}: {e}", kept.display()))?;
    let _ = std::fs::write(kept.join("plan.txt"), plan.text());
    let _ = std::fs::write(kept.join("log.txt"), log.join("\n") + "\n");
    let _ = std::fs::write(kept.join("report.txt"), report);
    Ok(kept)
}

fn copy_dir(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for e in std::fs::read_dir(from)? {
        let e = e?;
        let target = to.join(e.file_name());
        if e.file_type()?.is_dir() {
            copy_dir(&e.path(), &target)?;
        } else {
            std::fs::copy(e.path(), target)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A worker's outcome reads back as it was, its texts' tabs, line
    /// ends and backslashes too.
    #[test]
    fn an_outcome_reads_back_as_written() {
        let step = |patch| Step {
            edit: Edit::GrowFunction,
            compiled: 2,
            library_members: 1,
            incremental: 0.125,
            full: 0.3,
            fell_back: Some("a\tb\\c".to_owned()),
            plan: Some(([1, 2, 3, 4, 5], vec!["x".to_owned(), "y\nz".to_owned()])),
            types: Some([9, 8, 7]),
            patch,
        };
        let o = Outcome {
            seed: 42,
            steps: vec![
                step(Some(Ok(()))),
                step(Some(Err("no room\r\n".to_owned()))),
                step(None),
            ],
            failure: Some("step 3:\n\tnot equivalent".to_owned()),
            patch_checked: 17,
            patched: vec!["exact".to_owned()],
        };
        let back = decode_outcome(&encode_outcome(&o)).unwrap();
        assert_eq!(encode_outcome(&back), encode_outcome(&o));
        assert_eq!(back.failure, o.failure);
        assert_eq!(back.steps[1].patch, o.steps[1].patch);
        assert_eq!(back.steps[0].plan, o.steps[0].plan);
        assert_eq!(back.steps[0].fell_back, o.steps[0].fell_back);
        assert_eq!(back.steps[0].incremental.to_bits(), 0.125f64.to_bits());
        // (Cut short: none.)
        let text = encode_outcome(&o);
        assert!(decode_outcome(&text[..text.len() - 4]).is_none());
    }

    #[test]
    fn a_plan_reads_back_as_written() {
        let p = Plan::random(7, 5, 2, 30);
        assert_eq!(Plan::parse(&p.text()).unwrap(), p);
    }

    #[test]
    fn a_plan_is_the_same_for_the_same_seed() {
        assert_eq!(Plan::random(11, 6, 0, 20), Plan::random(11, 6, 0, 20));
        assert_ne!(Plan::random(11, 6, 0, 20), Plan::random(12, 6, 0, 20));
    }

    #[test]
    fn every_edit_has_a_name_that_names_it() {
        for &e in Edit::ALL {
            assert_eq!(Edit::from_name(e.name()), Some(e));
        }
    }
}
