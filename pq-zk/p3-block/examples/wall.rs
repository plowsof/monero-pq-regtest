//! Where the wall time goes: wall [N transfers] [same]
//! Every 5 ms a sampler thread notes which spans the main thread is inside and how much CPU time the
//! process used since the last sample. Per span (the innermost one open on the main thread, and the span
//! path from the top) it prints the wall time and the average number of cores busy meanwhile.
//! Work that the main thread hands to rayon counts against the span the main thread waits in.
use pq_p3_block::*;
use pq_p3_transfer::sample;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::thread::ThreadId;
use std::time::{Duration, Instant};
use tracing::span::{Attributes, Id};
use tracing::Subscriber;
use tracing_subscriber::layer::{Context, Layer};
use tracing_subscriber::prelude::*;
use tracing_subscriber::registry::LookupSpan;

static STACK: Mutex<Vec<String>> = Mutex::new(Vec::new());
static STOP: AtomicBool = AtomicBool::new(false);

struct Name(String);

struct Main(ThreadId);

impl<S: Subscriber + for<'a> LookupSpan<'a>> Layer<S> for Main {
    fn on_new_span(&self, _: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        let span = ctx.span(id).unwrap();
        let m = span.metadata();
        let name = format!("{}::{}", m.target().split("::").next().unwrap(), m.name());
        span.extensions_mut().insert(Name(name));
    }
    fn on_enter(&self, id: &Id, ctx: Context<'_, S>) {
        if std::thread::current().id() == self.0 {
            let span = ctx.span(id).unwrap();
            let name = span.extensions().get::<Name>().unwrap().0.clone();
            STACK.lock().unwrap().push(name);
        }
    }
    fn on_event(&self, e: &tracing::Event<'_>, _: Context<'_, S>) {
        // TABLE_ROWS: each distinct set of table sizes, once
        let profile = e.metadata().target().starts_with("p3_circuit");
        if (e.metadata().target() == "table_rows" && std::env::var_os("TABLE_ROWS").is_some()) || profile {
            struct V(String);
            impl tracing::field::Visit for V {
                fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                    if f.name() == "message" {
                        self.0 = format!("{v:?}");
                    }
                }
            }
            let mut v = V(String::new());
            e.record(&mut v);
            static SEEN: Mutex<Vec<String>> = Mutex::new(Vec::new());
            let mut seen = SEEN.lock().unwrap();
            if profile && !v.0.contains("[PROFILING]") {
                return;
            }
            if !seen.contains(&v.0) {
                println!("  tables: {}", v.0);
                seen.push(v.0);
            }
        }
    }

    fn on_exit(&self, _: &Id, _: Context<'_, S>) {
        if std::thread::current().id() == self.0 {
            STACK.lock().unwrap().pop();
        }
    }
}

/// CPU seconds this process used so far (user + system)
fn cpu() -> f64 {
    let s = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let after = s.rsplit(')').next().unwrap_or("");
    let f: Vec<&str> = after.split_whitespace().collect();
    // fields 14 and 15 of the line; after the name, state is the first
    let t = |i: usize| f.get(i).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
    (t(11) + t(12)) / 100.0
}

#[derive(Default, Clone, Copy)]
struct Acc {
    wall: f64,
    cpu: f64,
}

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(2);
    tracing_subscriber::registry()
        .with(Main(std::thread::current().id()).with_filter(tracing_subscriber::filter::LevelFilter::DEBUG))
        .init();
    #[cfg(feature = "gpu")]
    {
        if std::env::var_os("QUOTIENT_CHECK").is_some() {
            // only the quotient through the kernels, each checked against the CPU's
            pq_p3_gpu::enable_quotient_only();
            pq_p3_gpu::check_quotients(true);
        } else if std::env::var_os("RESIDENT").is_some() {
            // each proof's LDEs kept on the card from commit to opening
            pq_p3_gpu::enable_resident();
            println!("LDEs kept on the card from commit to opening");
        } else {
            pq_p3_gpu::enable();
        }
        println!("LDEs and Merkle trees: pq-p3-gpu, {}", if pq_p3_gpu::is_gpu() { "on the GPU" } else { "its kernels on the CPU" });
    }

    if std::env::var_os("SKIP_CHILD_CHECKS").is_some() {
        skip_native_child_checks(true);
        println!("native child checks skipped");
    }
    let sampler = std::thread::spawn(|| {
        let mut inner: HashMap<String, Acc> = HashMap::new();
        let mut path: HashMap<String, Acc> = HashMap::new();
        let (mut t, mut c) = (Instant::now(), cpu());
        while !STOP.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(5));
            let stack = STACK.lock().unwrap().clone();
            let (t2, c2) = (Instant::now(), cpu());
            let (dw, dc) = ((t2 - t).as_secs_f64(), c2 - c);
            (t, c) = (t2, c2);
            let leaf = stack.last().cloned().unwrap_or_else(|| "(no span)".into());
            let p = if stack.is_empty() { "(no span)".into() } else { stack.iter().take(5).cloned().collect::<Vec<_>>().join(" > ") };
            for (m, k) in [(&mut inner, leaf), (&mut path, p)] {
                let a = m.entry(k).or_default();
                a.wall += dw;
                a.cpu += dc;
            }
        }
        (inner, path)
    });

    // "same" as the second argument: every transfer 1 in, 2 out; else four shapes in turn
    let same = std::env::args().nth(2).as_deref() == Some("same");
    let shapes = if same { [(1, 2); 4] } else { [(1, 2), (2, 2), (1, 1), (2, 1)] };
    let t0 = Instant::now();
    let leaves: Vec<Leaf> = (0..n)
        .map(|i| {
            let (a, b) = shapes[i % shapes.len()];
            Leaf::prove(&sample::transfer(a, b, i as u64 + 1)).unwrap()
        })
        .collect();
    let leaf_time = t0.elapsed();
    let t1 = Instant::now();
    let root = prove_block(&leaves, &mut |s| println!("  {s}")).unwrap();
    let fold_time = t1.elapsed();
    let expected = block_statement(leaves.iter().map(|l| &l.statement[..]));
    verify(&root, &expected).unwrap();
    println!("block proof verified; circuits built (chain, fold): {:?}", circuits_built());
    if std::env::var_os("AGAIN").is_some() {
        let t = Instant::now();
        let again = prove_block(&leaves, &mut |s| println!("  again: {s}")).unwrap();
        let second = t.elapsed();
        verify(&again, &expected).unwrap();
        println!("second block with the circuits kept: folding {second:.1?}, verified");
    }
    // COMPARE (gpu builds): the same leaves, circuits kept, proved on the CPU then on the GPU, twice each
    #[cfg(feature = "gpu")]
    if std::env::var_os("COMPARE").is_some() {
        for round in 0..2 {
            for gpu in [false, true] {
                pq_p3_gpu::set_cpu_only(!gpu);
                let who = if gpu { "GPU" } else { "CPU" };
                let t = Instant::now();
                let b = prove_block(&leaves, &mut |_| {}).unwrap();
                let whole = t.elapsed();
                verify(&b, &expected).unwrap();
                let mut acc = Accumulator::new();
                for l in &leaves[..n - 1] {
                    acc.push(l).unwrap();
                }
                let t = Instant::now();
                acc.push(&leaves[n - 1]).unwrap();
                let streamed = acc.finish().unwrap();
                let tail = t.elapsed();
                verify(&streamed, &expected).unwrap();
                println!("compare round {round}, {who}: whole block {whole:.1?}, after the last transfer {tail:.1?}, both verified");
            }
        }
        pq_p3_gpu::set_cpu_only(false);
    }
    // STREAM: the same block folded while its transfers arrive; what is left once the last one is in
    for round in 0..if std::env::var_os("STREAM").is_some() { 2 } else { 0 } {
        let mut acc = Accumulator::new();
        let t = Instant::now();
        for l in &leaves[..n - 1] {
            acc.push(l).unwrap();
        }
        let before = t.elapsed();
        let t = Instant::now();
        acc.push(&leaves[n - 1]).unwrap();
        let streamed = acc.finish().unwrap();
        let tail = t.elapsed();
        verify(&streamed, &expected).unwrap();
        println!("while arriving (round {round}): {before:.1?} before the last transfer, {tail:.1?} after it, verified; circuits built {:?}", circuits_built());
    }
    let wall = (leaf_time + fold_time).as_secs_f64();
    STOP.store(true, Ordering::Relaxed);
    let (inner, path) = sampler.join().unwrap();
    println!("{n} transfer proofs {leaf_time:.1?}; block proof {} bytes, folding {fold_time:.1?}; wall {wall:.1}s", proof_bytes(&root));
    #[cfg(feature = "gpu")]
    {
        let [lde, stage, tree, wait] = pq_p3_gpu::times();
        println!("  pq-p3-gpu: {} LDEs ({lde:.1}s), {} trees (gathered {stage:.1}s, C {tree:.1}s), waiting for a slot {wait:.1}s (summed over threads), {} fell back to the CPU", pq_p3_gpu::calls().0, pq_p3_gpu::calls().1, pq_p3_gpu::fallbacks());
        let (q, qt) = pq_p3_gpu::quotients();
        println!("  quotients: {q} through the kernels ({qt:.1}s), {} checked equal to the CPU's", pq_p3_gpu::quotients_checked());
        let [commits, declined, downloads, reduces, peak] = pq_p3_gpu::resident_stats();
        let (pg, pc) = pq_p3_gpu::proof_counts();
        println!("  proofs: {pg} on the card, {pc} on the CPU");
        println!("  kept on the card: {commits} commits ({declined} did not fit, on the CPU), {downloads} matrices copied back whole, {reduces} reductions on the card, peak {:.1} GB", peak as f64 / 1e9);
        let c = pq_p3_gpu::c_times();
        println!(
            "  in the C code (summed over slots): LDE in {:.1}s, kernels {:.1}s, out {:.1}s; trees in {:.1}s, kernels {:.1}s, out {:.1}s; quotients gathered {:.1}s, in {:.1}s, kernel {:.1}s, out {:.1}s",
            c[0], c[1], c[2], c[3], c[4], c[5], pq_p3_gpu::quotient_gather_seconds(), c[6], c[7], c[8]
        );
    }
    for (title, m, rows) in [("innermost span open on the main thread", inner, 40), ("span path from the top (5 deep)", path, 60)] {
        let mut v: Vec<_> = m.into_iter().collect();
        v.sort_by(|a, b| b.1.wall.partial_cmp(&a.1.wall).unwrap());
        println!("\n{title}\n{:>8} {:>6} {:>6}  span", "wall s", "wall%", "cores");
        for (k, a) in v.iter().take(rows) {
            println!("{:>8.1} {:>5.1}% {:>6.1}  {k}", a.wall, 100.0 * a.wall / wall, if a.wall > 0.0 { a.cpu / a.wall } else { 0.0 });
        }
    }
}
