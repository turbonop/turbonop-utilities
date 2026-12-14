//! How busy a trace's busiest process kept the processors, over time: its
//! sampled CPU, user and kernel, in each slice (100 ms, or `SLICE` ms).
//!
//!     cargo run --release -p turbonop-trace-analysis --example busy -- trace.etl
//!
//! The output names the process, so it is for your own traces.

use turbonop_global_alloc as _;

use turbonop_etl::Etl;
use turbonop_trace::etw;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args().nth(1).ok_or("usage: busy trace.etl")?;
    let slice_ms: i64 = std::env::var("SLICE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(100);
    let map = turbonop_mmap::Mmap::open(path)?;
    let etl = Etl::parse(&map)?;
    let (trace, _) = etw::import(&etl)?;
    let s = &trace.samples;
    // The process with the most samples.
    let mut per_process = vec![0u64; trace.processes.len()];
    for (k, &t) in s.thread.iter().enumerate() {
        if let Some(th) = trace.threads.get(t.index()) {
            per_process[th.process.index()] += u64::from(s.weight[k]);
        }
    }
    let Some((top, _)) = per_process.iter().enumerate().max_by_key(|&(_, n)| *n) else {
        return Ok(());
    };
    // The sample interval (the trace's, in nanoseconds), in milliseconds
    // (1 if unknown).
    #[allow(clippy::cast_precision_loss)]
    let interval_ms = trace
        .sample_interval
        .map_or(1.0, |ns| ns as f64 / 1_000_000.0);
    let mut user: Vec<f64> = Vec::new();
    let mut kernel: Vec<f64> = Vec::new();
    let mut first: Option<i64> = None;
    for (k, &t) in s.thread.iter().enumerate() {
        let Some(th) = trace.threads.get(t.index()) else {
            continue;
        };
        if th.process.index() != top {
            continue;
        }
        let ms = trace.clock.nanos(s.time[k]) / 1_000_000;
        let start = *first.get_or_insert(ms);
        let b = usize::try_from((ms - start) / slice_ms).unwrap_or(0);
        if user.len() <= b {
            user.resize(b + 1, 0.0);
            kernel.resize(b + 1, 0.0);
        }
        // (Each sample stands for one sample interval of one processor.)
        let w = interval_ms;
        if s.ip[k] >> 63 != 0 {
            kernel[b] += w;
        } else {
            user[b] += w;
        }
    }
    println!(
        "{}: CPU ms per {slice_ms} ms (user + kernel = busy processors x {slice_ms}), from its first sample, {} ms into the trace (add it for a hotcallers WINDOW)",
        trace.processes[top].name,
        first.unwrap_or(0)
    );
    for (b, (u, k)) in user.iter().zip(&kernel).enumerate() {
        #[allow(clippy::cast_precision_loss)]
        let busy = (u + k) / slice_ms as f64;
        println!(
            "{:7.1} s  user {:7.0}  kernel {:7.0}  busy {:5.1}",
            (b as i64 * slice_ms) as f64 / 1000.0,
            u,
            k,
            busy
        );
    }
    Ok(())
}
