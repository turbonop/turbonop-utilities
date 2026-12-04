//! The fuzzer: seeded sequences of edits to a generated program; at each
//! step, its changed sources compiled, an incremental link and a full link
//! of the same objects, and the two compared for equivalence. Sequences run
//! side by side (one per pair of cores: each step's compile and links use
//! a few).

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
    /// Where each sequence works (`seq-<seed>`), and failures are kept.
    pub work: PathBuf,
    /// The full link's linker.
    pub linker: PathBuf,
    /// The incremental link's.
    pub incremental_linker: PathBuf,
    pub omissions: Omissions,
    /// Sequences run at once.
    pub jobs: usize,
}

/// One step's outcome.
struct Step {
    edit: Edit,
    compiled: usize,
    incremental: f64,
    full: f64,
    /// Why the incremental linker linked in full, if it says.
    fell_back: Option<String>,
}

/// A sequence's outcome: its steps, and the first failure.
struct Outcome {
    seed: u64,
    steps: Vec<Step>,
    failure: Option<String>,
}

/// Runs the sequences; returns whether all were equivalent throughout.
pub fn run(s: &Settings) -> Result<bool, String> {
    std::fs::create_dir_all(&s.work).map_err(|e| format!("{}: {e}", s.work.display()))?;
    let seeds: Vec<u64> = (0..s.sequences as u64).map(|i| s.seed + i).collect();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let outcomes = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..s.jobs.clamp(1, seeds.len().max(1)) {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(&seed) = seeds.get(i) else { break };
                    let o = sequence(s, seed);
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
    // The fallbacks: how often each edit made the incremental linker link
    // in full, and why.
    let mut by_edit: std::collections::BTreeMap<&str, (usize, usize)> = Default::default();
    let mut reasons: std::collections::BTreeMap<&str, usize> = Default::default();
    for s in &steps {
        let e = by_edit.entry(s.edit.name()).or_default();
        e.0 += 1;
        if let Some(r) = &s.fell_back {
            e.1 += 1;
            *reasons.entry(r.as_str()).or_default() += 1;
        }
    }
    println!("edits (steps, of them linked in full):");
    for (e, (n, full)) in &by_edit {
        println!("  {e}: {n}, {full}");
    }
    if !reasons.is_empty() {
        println!("why linked in full:");
        for (r, n) in &reasons {
            println!("  {n}: {r}");
        }
    }
    for o in &failures {
        println!("seed {}: {}", o.seed, o.failure.as_deref().unwrap_or(""));
    }
    failures.is_empty()
}

fn sequence(s: &Settings, seed: u64) -> Outcome {
    let mut out = Outcome {
        seed,
        steps: Vec::new(),
        failure: None,
    };
    let dir = s.work.join(format!("seq-{seed}"));
    if let Err(e) = run_sequence(s, seed, &dir, &mut out) {
        out.failure = Some(e);
    }
    out
}

fn run_sequence(s: &Settings, seed: u64, dir: &Path, out: &mut Outcome) -> Result<(), String> {
    let io = |p: &Path, e: std::io::Error| format!("{}: {e}", p.display());
    if dir.exists() {
        std::fs::remove_dir_all(dir).map_err(|e| io(dir, e))?;
    }
    let (src, obj, inc, full) = (dir.join("src"), dir.join("obj"), dir.join("inc"), dir.join("full"));
    for d in [&src, &obj, &inc, &full] {
        std::fs::create_dir_all(d).map_err(|e| io(d, e))?;
    }
    let mut r = Random::new(seed);
    let mut project = Project::new(&mut r, s.units);
    let mut log = vec![format!("seed {seed}: {} units", project.units.len())];
    // Step 0 links what was generated; each step after it, one edit.
    for step in 0..=s.steps {
        let edit = if step == 0 {
            Edit::AddUnit
        } else {
            let e = Edit::pick(&mut r);
            project.apply(e, &mut r)
        };
        let compiled = write_and_compile(&project, &src, &obj)?;
        let objects = objects(&obj)?;
        let started = Instant::now();
        let fell_back = link(&s.incremental_linker, &objects, &inc, true)?;
        let incremental = started.elapsed().as_secs_f64();
        let started = Instant::now();
        link(&s.linker, &objects, &full, false)?;
        let full_time = started.elapsed().as_secs_f64();
        log.push(format!(
            "step {step}: {} ({compiled} compiled; incremental {incremental:.3} s{}, full {full_time:.3} s)",
            edit.name(),
            fell_back
                .as_ref()
                .map_or_else(String::new, |r| format!(", linked in full: {r}"))
        ));
        let v = verdict::compare(&full.join("p.exe"), &inc.join("p.exe"), s.omissions)?;
        out.steps.push(Step {
            edit,
            compiled,
            incremental,
            full: full_time,
            fell_back: if step == 0 { None } else { fell_back },
        });
        if !v.equivalent {
            let kept = keep_failure(s, seed, step, dir, &log, &v.text)?;
            return Err(format!(
                "step {step} ({}) not equivalent; kept in {}",
                edit.name(),
                kept.display()
            ));
        }
    }
    let _ = std::fs::write(dir.join("log.txt"), log.join("\n") + "\n");
    Ok(())
}

/// Writes the sources whose text changed, and compiles the units among
/// them (all of them if the header changed); removes what was removed.
/// Returns how many were compiled.
fn write_and_compile(p: &Project, src: &Path, obj: &Path) -> Result<usize, String> {
    let sources = p.sources();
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
    // What was removed: its source and object.
    let live: std::collections::HashSet<String> = sources.iter().map(|(n, _)| n.clone()).collect();
    for e in std::fs::read_dir(src).map_err(|e| format!("{}: {e}", src.display()))?.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !live.contains(&name) {
            let _ = std::fs::remove_file(e.path());
            let _ = std::fs::remove_file(obj.join(Path::new(&name).with_extension("obj")));
        }
    }
    if compile.is_empty() {
        return Ok(0);
    }
    let mut c = Command::new("cl");
    c.current_dir(src)
        .args(["/c", "/nologo", "/Od", "/Z7", "/RTC1", "/EHsc", "/MDd", "/Brepro", "/MP"])
        .arg(format!("/Fo{}\\", obj.display()))
        .args(&compile);
    let o = c.output().map_err(|e| format!("cl: {e}"))?;
    if !o.status.success() {
        return Err(format!(
            "cl failed: {}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ));
    }
    Ok(compile.len())
}

/// The objects, sorted (main first, then the units by number: the same
/// order for both links).
fn objects(obj: &Path) -> Result<Vec<PathBuf>, String> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(obj)
        .map_err(|e| format!("{}: {e}", obj.display()))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "obj"))
        .collect();
    let key = |p: &PathBuf| {
        let stem = p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        (stem != "main", stem.trim_start_matches('u').parse::<u64>().unwrap_or(0))
    };
    v.sort_by_key(key);
    Ok(v)
}

/// Links `objects` into `dir`\p.exe; incrementally, or not. Returns, for an
/// incremental link, why it linked in full if it says so.
fn link(linker: &Path, objects: &[PathBuf], dir: &Path, incremental: bool) -> Result<Option<String>, String> {
    let mut c = Command::new(linker);
    c.args(["/nologo", "/DEBUG", "/SUBSYSTEM:CONSOLE"])
        .arg(if incremental { "/INCREMENTAL" } else { "/INCREMENTAL:NO" })
        .arg(format!("/OUT:{}", dir.join("p.exe").display()))
        .arg(format!("/PDB:{}", dir.join("p.pdb").display()))
        .args(objects)
        .arg("kernel32.lib");
    if incremental {
        c.arg("/VERBOSE:INCR");
    }
    let o = c.output().map_err(|e| format!("{}: {e}", linker.display()))?;
    let text = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    if !o.status.success() {
        return Err(format!("{} failed: {text}", linker.display()));
    }
    Ok(text
        .lines()
        .find(|l| l.contains("performing full link") || l.contains("full link"))
        .map(|l| {
            // (The reason, without the paths that name this sequence's.)
            let l = l.trim();
            let l = l.strip_prefix("LINK : ").unwrap_or(l);
            let dirs = [dir.display().to_string(), dir.parent().map(|p| p.display().to_string()).unwrap_or_default()];
            dirs.iter().fold(l.to_owned(), |acc, d| if d.is_empty() { acc } else { acc.replace(d.as_str(), "") })
        }))
}

/// Keeps a failing step's sources, objects and outputs, with the log and
/// the report, under `work`\failures.
fn keep_failure(s: &Settings, seed: u64, step: usize, dir: &Path, log: &[String], report: &str) -> Result<PathBuf, String> {
    let kept = s.work.join("failures").join(format!("seed-{seed}-step-{step}"));
    let _ = std::fs::remove_dir_all(&kept);
    copy_dir(dir, &kept).map_err(|e| format!("{}: {e}", kept.display()))?;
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
