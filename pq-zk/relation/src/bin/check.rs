//! pq-check <witness.json>...: checks the relation natively (no SP1), to test the Rust equations against monerod.
fn main() {
    let files: Vec<String> = std::env::args().skip(1).collect();
    if files.is_empty() {
        eprintln!("usage: pq-check <witness.json>...");
        std::process::exit(2);
    }
    let mut failed = 0;
    for f in &files {
        match pq_relation::json::read_input(f).map_err(|e| e.to_string()).and_then(|i| {
            let root_hex = std::fs::read_to_string(f).ok().and_then(|t| {
                serde_json::from_str::<serde_json::Value>(&t).ok()?.get("legacy_root")?.as_str().map(String::from)
            });
            pq_relation::relation(&i).map_err(String::from).map(|p| (p, root_hex))
        }) {
            Ok((p, root_hex)) => {
                let root = hex::encode(p.legacy_root);
                let same = root_hex.as_deref() == Some(root.as_str());
                println!("ok {f}: path {} root {} {}", p.path, root, if same { "(matches monerod)" } else { "(DIFFERS from monerod)" });
                if !same {
                    failed += 1;
                }
            }
            Err(e) => {
                println!("FAIL {f}: {e}");
                failed += 1;
            }
        }
    }
    std::process::exit(if failed == 0 { 0 } else { 1 });
}
