//! SigmaOS-system-scripts — thin CLI entry point.
//!
//! The library lives in `src/lib.rs`; this binary only wires argv/stdout.

use sigmaos_system_scripts_lib::Component;

fn main() {
    let mut component = Component::new();
    if let Err(e) = component.init().and_then(|_| component.run()) {
        eprintln!("SigmaOS-system-scripts: {e}");
        std::process::exit(1);
    }
    println!("SigmaOS-system-scripts: ok");
}
