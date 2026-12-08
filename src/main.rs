#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! sigmaos-system-scripts — script inventory and hygiene audit CLI.

use std::process::ExitCode;
use system_scripts as lib;

fn usage() -> ! {
    eprintln!("usage: sigmaos-system-scripts <cmd> [dir...]");
    eprintln!("  list [dir...]     inventory scripts (default scan dirs)");
    eprintln!("  audit [dir...]    inventory + hygiene findings");
    eprintln!("  bashisms <file>   lint a file for bashisms (sh dialect)");
    std::process::exit(2);
}

fn dirs(args: &[String]) -> Vec<std::path::PathBuf> {
    if args.is_empty() {
        lib::default_dirs()
    } else {
        args.iter().map(std::path::PathBuf::from).collect()
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }
    match args[0].as_str() {
        "list" | "audit" => {
            let audit = args[0] == "audit";
            let ds = dirs(&args[1..]);
            let mut all = Vec::new();
            for d in &ds {
                all.extend(lib::scan_dir(d, audit));
            }
            for s in &all {
                println!(
                    "{:<10} {:<6} {:>8}  {}",
                    format!("{:?}", s.interpreter)
                        .split('(')
                        .next()
                        .unwrap_or("?")
                        .to_lowercase(),
                    if s.executable { "x" } else { "-" },
                    s.size,
                    s.path.display()
                );
                for f in &s.findings {
                    println!("    {:<5} {:<22} {}", f.severity.label(), f.rule, f.message);
                }
            }
            let (total, e, w, i) = lib::summarize(&all);
            eprintln!("{total} scripts — {e} errors, {w} warnings, {i} infos");
            if e > 0 {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        "bashisms" if args.len() == 2 => {
            let text = match std::fs::read_to_string(&args[1]) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            // skip shebang line
            let body = text.lines().skip(1).collect::<Vec<_>>().join("\n");
            let hits = lib::bashisms(&body);
            if hits.is_empty() {
                println!("no bashisms detected");
                ExitCode::SUCCESS
            } else {
                for (rule, snip) in &hits {
                    println!("{rule:<20} {snip}");
                }
                eprintln!("{} bashisms", hits.len());
                ExitCode::FAILURE
            }
        }
        _ => usage(),
    }
}
