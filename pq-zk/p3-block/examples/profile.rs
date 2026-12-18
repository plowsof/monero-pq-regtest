//! Where proving time goes, by Plonky3's own tracing spans: profile [N transfers]
//! Prints, per span name, the wall time inside it (total) and outside its child spans (self).
use pq_p3_block::*;
use pq_p3_transfer::sample;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tracing::span::{Attributes, Id};
use tracing::Subscriber;
use tracing_subscriber::layer::{Context, Layer};
use tracing_subscriber::prelude::*;
use tracing_subscriber::registry::LookupSpan;

struct Open {
    start: Instant,
    children: Duration,
}

#[derive(Default)]
struct Totals(Mutex<HashMap<String, (Duration, Duration, u64)>>);

struct Timer(&'static Totals);

impl<S: Subscriber + for<'a> LookupSpan<'a>> Layer<S> for Timer {
    fn on_new_span(&self, _: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        let span = ctx.span(id).unwrap();
        span.extensions_mut().insert(Open { start: Instant::now(), children: Duration::ZERO });
    }
    fn on_close(&self, id: Id, ctx: Context<'_, S>) {
        let span = ctx.span(&id).unwrap();
        let (total, children) = {
            let ext = span.extensions();
            let o = ext.get::<Open>().unwrap();
            (o.start.elapsed(), o.children)
        };
        // a child's time counts against its parent only when both ran on the same thread of control
        if let Some(parent) = span.parent() {
            if let Some(p) = parent.extensions_mut().get_mut::<Open>() {
                p.children += total;
            }
        }
        let name = format!("{}::{}", span.metadata().target().split("::").next().unwrap(), span.name());
        let mut m = self.0 .0.lock().unwrap();
        let e = m.entry(name).or_default();
        e.0 += total;
        e.1 += total.saturating_sub(children);
        e.2 += 1;
    }
}

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(2);
    let totals: &'static Totals = Box::leak(Box::default());
    tracing_subscriber::registry()
        .with(Timer(totals).with_filter(tracing_subscriber::filter::LevelFilter::DEBUG))
        .init();
    let shapes = [(1, 2), (2, 2), (1, 1), (2, 1)];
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
    println!("{n} transfer proofs {leaf_time:.1?}; block proof {} bytes, folding {fold_time:.1?}", proof_bytes(&root));
    let wall = t0.elapsed();
    let m = totals.0.lock().unwrap();
    let mut rows: Vec<_> = m.iter().collect();
    rows.sort_by(|a, b| b.1 .1.cmp(&a.1 .1));
    println!("\n{:<64} {:>10} {:>10} {:>7} {:>6}", "span", "total s", "self s", "calls", "self%");
    for (k, (tot, slf, c)) in rows.iter().take(40) {
        println!(
            "{:<64} {:>10.1} {:>10.1} {:>7} {:>5.1}%",
            k,
            tot.as_secs_f64(),
            slf.as_secs_f64(),
            c,
            100.0 * slf.as_secs_f64() / wall.as_secs_f64()
        );
    }
    let spanned: f64 = m.values().map(|v| v.1.as_secs_f64()).sum();
    println!("\nwall {:.1}s; inside spans (self, summed) {:.1}s; outside any span {:.1}s", wall.as_secs_f64(), spanned, wall.as_secs_f64() - spanned);
}
