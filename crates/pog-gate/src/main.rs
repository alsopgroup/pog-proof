use pog_gate::{evaluate_trace, ActionTrace, Policy};
use std::env;
use std::fs;
use std::process;

fn usage() -> ! {
    eprintln!(
        "Usage: pog-gate check --policy <policy.json> --trace <trace.json>\n\n         Evaluates a canonical AI agent-wallet action trace against a strict Pog Gate policy\n         and emits a deterministic JSON verdict on stdout."
    );
    process::exit(2);
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 || args[1] != "check" {
        usage();
    }

    let mut policy_path: Option<String> = None;
    let mut trace_path: Option<String> = None;

    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--policy" => {
                i += 1;
                policy_path = args.get(i).cloned();
            }
            "--trace" => {
                i += 1;
                trace_path = args.get(i).cloned();
            }
            _ => usage(),
        }
        i += 1;
    }

    let policy_file = policy_path.unwrap_or_else(|| usage());
    let trace_file = trace_path.unwrap_or_else(|| usage());

    let policy_raw = fs::read_to_string(&policy_file).unwrap_or_else(|e| {
        eprintln!("Failed to read policy file {}: {}", policy_file, e);
        process::exit(1);
    });
    let trace_raw = fs::read_to_string(&trace_file).unwrap_or_else(|e| {
        eprintln!("Failed to read trace file {}: {}", trace_file, e);
        process::exit(1);
    });

    let policy: Policy = serde_json::from_str(&policy_raw).unwrap_or_else(|e| {
        eprintln!("Invalid policy JSON: {}", e);
        process::exit(1);
    });
    let trace: ActionTrace = serde_json::from_str(&trace_raw).unwrap_or_else(|e| {
        eprintln!("Invalid trace JSON: {}", e);
        process::exit(1);
    });

    let verdict = evaluate_trace(&policy, &trace);
    let out = serde_json::to_string_pretty(&verdict).expect("serialize verdict");
    println!("{}", out);
}
