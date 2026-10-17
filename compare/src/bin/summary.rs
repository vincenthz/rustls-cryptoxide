//! Turns criterion's output into one table per benchmark family.
//!
//! `cargo bench` prints each measurement as it is taken, which is unreadable
//! when the point is to compare four providers on forty benchmarks. This reads
//! the JSON criterion leaves in `target/criterion` and lays it out
//! provider-by-provider, with each provider's result also expressed relative
//! to this crate's own.

use std::collections::BTreeMap;
use std::path::Path;

use rustls_provider_compare::PROVIDERS;
use serde_json::Value;

/// The provider everything else is quoted relative to.
const BASELINE: &str = "cryptoxide";

fn main() {
    let root = Path::new("target/criterion");
    if !root.is_dir() {
        eprintln!("no results in {}: run `cargo bench` first", root.display());
        std::process::exit(1);
    }

    // group -> provider -> (nanoseconds, bytes per iteration if any)
    let mut results: BTreeMap<String, BTreeMap<String, (f64, Option<f64>)>> = BTreeMap::new();
    collect(root, &mut results);

    if results.is_empty() {
        eprintln!("no estimates found under {}", root.display());
        std::process::exit(1);
    }

    let name_width = results
        .keys()
        .map(String::len)
        .max()
        .unwrap()
        .max("benchmark".len());
    const CELL: usize = 18;

    let mut last_family = String::new();
    for (group, per_provider) in &results {
        // A blank line and a fresh header whenever the family changes, so the
        // columns stay near the numbers they label.
        let family = group.split('/').next().unwrap().to_string();
        if family != last_family {
            println!();
            print!("  {:name_width$}", "benchmark");
            for provider in PROVIDERS {
                print!("  {:>CELL$}", provider.name);
            }
            println!();
            print!("  {}", "-".repeat(name_width));
            for _ in PROVIDERS {
                print!("  {}", "-".repeat(CELL));
            }
            println!();
            last_family = family;
        }

        print!("  {group:name_width$}");
        let baseline = per_provider.get(BASELINE).map(|(ns, _)| *ns);

        for provider in PROVIDERS {
            let cell = match per_provider.get(provider.name) {
                None => "-".to_string(),
                Some((ns, bytes)) => {
                    let value = match bytes {
                        // Throughput reads more naturally than time for the
                        // benchmarks that process a fixed number of bytes.
                        Some(bytes) => format!("{:>9}", rate(*bytes, *ns)),
                        None => format!("{:>9}", duration(*ns)),
                    };
                    match baseline {
                        Some(base) if provider.name != BASELINE => {
                            format!("{value} {:>5.2}x", base / ns)
                        }
                        _ => value,
                    }
                }
            };
            print!("  {cell:>CELL$}");
        }
        println!();
    }

    println!(
        "\n  Times are criterion medians. A multiplier is how many times \
         faster than {BASELINE} that provider is."
    );
}

/// Walk criterion's output directory, picking up each benchmark's median.
fn collect(dir: &Path, into: &mut BTreeMap<String, BTreeMap<String, (f64, Option<f64>)>>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect(&path, into);
            continue;
        }

        // Only the most recent run, and only where criterion recorded both
        // what was measured and the measurement.
        if path.file_name().unwrap() != "benchmark.json"
            || path.parent().unwrap().file_name().unwrap() != "new"
        {
            continue;
        }

        let Some(benchmark) = read_json(&path) else {
            continue;
        };
        let Some(estimates) = read_json(&path.with_file_name("estimates.json")) else {
            continue;
        };

        let (Some(group), Some(function), Some(median)) = (
            benchmark["group_id"].as_str(),
            benchmark["function_id"].as_str(),
            estimates["median"]["point_estimate"].as_f64(),
        ) else {
            continue;
        };

        let bytes = benchmark["throughput"]["Bytes"].as_f64();
        into.entry(group.to_string())
            .or_default()
            .insert(function.to_string(), (median, bytes));
    }
}

fn read_json(path: &Path) -> Option<Value> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

fn duration(ns: f64) -> String {
    match ns {
        ns if ns < 1_000.0 => format!("{ns:.0} ns"),
        ns if ns < 1_000_000.0 => format!("{:.1} µs", ns / 1_000.0),
        ns if ns < 1_000_000_000.0 => format!("{:.1} ms", ns / 1_000_000.0),
        ns => format!("{:.2} s", ns / 1_000_000_000.0),
    }
}

fn rate(bytes: f64, ns: f64) -> String {
    let mib_per_second = bytes * 1_000_000_000.0 / ns / (1024.0 * 1024.0);
    format!("{mib_per_second:.0} MiB/s")
}
