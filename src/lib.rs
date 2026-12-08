#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! system-scripts — script inventory and hygiene audit.
//!
//! Real implementation inspired by shellcheck(1), checkbashisms(1)
//! and distro profile.d(5)/cron.d conventions:
//! - Scan script dirs for executable/text files.
//! - Classify by shebang interpreter (sh/bash/zsh/python/perl/env -S…).
//! - Hygiene findings: missing shebang, CRLF line endings, non-UTF8,
//!   interpreter not installed, oversized scripts, binary masquerading
//!   as script, world-writable.
//! - Shell dialect lint: bashisms in #!/bin/sh scripts
//!   ([[ ]], ==, arrays, local, function keyword, pipefail).
//!
//! Env: SIGMAOS_SCRIPT_DIRS (colon-separated; default
//! /etc/profile.d:/etc/init.d:/etc/cron.d:/usr/local/bin).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Info,
    Warn,
    Error,
}

impl Severity {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub severity: Severity,
    pub rule: &'static str,
    pub message: String,
}

/// Interpreter classification from shebang.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Interpreter {
    Sh,
    Bash,
    Zsh,
    Dash,
    Fish,
    Python,
    Perl,
    Ruby,
    Node,
    Env, // #!/usr/bin/env <prog>
    Other(String),
    None,
}

impl Interpreter {
    /// Canonical interpreter binary name for PATH lookup.
    pub fn binary(&self) -> Option<&str> {
        match self {
            Self::Sh => Some("sh"),
            Self::Bash => Some("bash"),
            Self::Zsh => Some("zsh"),
            Self::Dash => Some("dash"),
            Self::Fish => Some("fish"),
            Self::Python => Some("python3"),
            Self::Perl => Some("perl"),
            Self::Ruby => Some("ruby"),
            Self::Node => Some("node"),
            Self::Env => None,
            Self::Other(s) => Some(s.as_str()),
            Self::None => None,
        }
    }

    /// True for POSIX sh-family interpreters.
    pub fn is_sh_family(&self) -> bool {
        matches!(self, Self::Sh | Self::Bash | Self::Zsh | Self::Dash)
    }
}

/// Parse a shebang line (`#!...`) into an Interpreter.
pub fn parse_shebang(line: &str) -> Interpreter {
    let Some(rest) = line.strip_prefix("#!") else {
        return Interpreter::None;
    };
    let mut it = rest.split_whitespace();
    let prog = it.next().unwrap_or("");
    // basename of interpreter path
    let base = prog.rsplit('/').next().unwrap_or(prog);
    // handle #!/usr/bin/env bash
    if base == "env" {
        if let Some(real) = it.next() {
            let rb = real.rsplit('/').next().unwrap_or(real);
            return match rb {
                "sh" => Interpreter::Sh,
                "bash" => Interpreter::Bash,
                "zsh" => Interpreter::Zsh,
                "dash" => Interpreter::Dash,
                "fish" => Interpreter::Fish,
                "python" | "python3" | "python2" => Interpreter::Python,
                "perl" => Interpreter::Perl,
                "ruby" => Interpreter::Ruby,
                "node" | "nodejs" => Interpreter::Node,
                other => Interpreter::Other(other.to_string()),
            };
        }
        return Interpreter::Env;
    }
    match base {
        "sh" => Interpreter::Sh,
        "bash" => Interpreter::Bash,
        "zsh" => Interpreter::Zsh,
        "dash" => Interpreter::Dash,
        "fish" => Interpreter::Fish,
        "python" | "python3" | "python2" => Interpreter::Python,
        "perl" => Interpreter::Perl,
        "ruby" => Interpreter::Ruby,
        "node" | "nodejs" => Interpreter::Node,
        other => Interpreter::Other(other.to_string()),
    }
}

/// Shell dialect lint: detect bashisms in a #!/bin/sh script body.
/// Returns (rule, line-content-snippet) pairs.
pub fn bashisms(body: &str) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    for (i, line) in body.lines().enumerate() {
        let t = line.trim_start();
        if t.starts_with('#') {
            continue;
        }
        let checks: &[(&str, &str)] = &[
            ("[[ ]]", "[["),
            ("== comparison", "=="),
            ("array assign", "=("),
            ("local keyword", "local "),
            ("function keyword", "function "),
            ("pipefail", "pipefail"),
            ("process subst <()", "<("),
            ("herestring <<<", "<<<"),
            ("coproc", "coproc "),
        ];
        // `[[` must be followed by space/(/!/-( to be bash test syntax —
        // avoids matching POSIX bracket expressions like [[:space:]].
        let has_dbracket = ["[[ ", "[[(", "[[!", "[[-"].iter().any(|p| t.contains(p));
        for &(rule, pat) in checks {
            let hit = if pat == "[[" {
                has_dbracket
            } else {
                t.contains(pat)
            };
            // crude but effective: substring match on code part
            if hit {
                // avoid matching '==' inside strings is acceptable for lint
                out.push((
                    rule,
                    format!("{}: {}", i + 1, t.chars().take(60).collect::<String>()),
                ));
            }
        }
    }
    out
}

/// Audit one script file.
pub fn audit_file(path: &Path) -> Result<Vec<Finding>, std::io::Error> {
    let mut f = Vec::new();
    let meta = fs::metadata(path)?;
    let perm = meta.permissions();
    let mode = perm.mode();
    let name = path.display().to_string();

    let bytes = fs::read(path)?;
    // binary check: NUL byte in first 8k
    let head = &bytes[..bytes.len().min(8192)];
    if head.contains(&0) {
        f.push(Finding {
            severity: Severity::Error,
            rule: "binary-in-script-dir",
            message: format!("{name}: contains NUL bytes (binary file in script path)"),
        });
        return Ok(f);
    }
    let text = String::from_utf8_lossy(&bytes);
    if text.contains('\r') {
        f.push(Finding {
            severity: Severity::Warn,
            rule: "crlf",
            message: format!("{name}: CRLF line endings"),
        });
    }
    if !text.is_ascii() && text.chars().any(|c| c == '\u{fffd}') {
        f.push(Finding {
            severity: Severity::Warn,
            rule: "non-utf8",
            message: format!("{name}: invalid UTF-8 sequences"),
        });
    }

    let mut lines = text.lines();
    let first = lines.next().unwrap_or("");
    let interp = parse_shebang(first.trim_end());
    if interp == Interpreter::None {
        f.push(Finding {
            severity: Severity::Warn,
            rule: "no-shebang",
            message: format!("{name}: missing #! interpreter line"),
        });
    } else {
        // interpreter installed?
        if let Some(bin) = interp.binary() {
            // check common locations + PATH via `which`-like search
            let found = ["/bin", "/usr/bin", "/usr/local/bin", "/sbin", "/usr/sbin"]
                .iter()
                .any(|d| Path::new(d).join(bin).exists())
                || std::env::var_os("PATH")
                    .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(bin).exists()));
            if !found {
                f.push(Finding {
                    severity: Severity::Warn,
                    rule: "missing-interpreter",
                    message: format!("{name}: interpreter {bin:?} not found on system"),
                });
            }
        }
        // bashism lint for sh-family
        if interp == Interpreter::Sh || interp == Interpreter::Dash {
            let body: String = lines.collect::<Vec<_>>().join("\n");
            for (rule, snip) in bashisms(&body) {
                f.push(Finding {
                    severity: Severity::Info,
                    rule: match rule {
                        "[[ ]]" => "bashism-test",
                        "== comparison" => "bashism-eq",
                        "array assign" => "bashism-array",
                        "local keyword" => "bashism-local",
                        "function keyword" => "bashism-function",
                        "pipefail" => "bashism-pipefail",
                        "process subst <()" => "bashism-procsubst",
                        "herestring <<<" => "bashism-herestr",
                        _ => "bashism-coproc",
                    },
                    message: format!("{name}: possible bashism ({rule}) — {snip}"),
                });
            }
        }
    }

    if mode & 0o002 != 0 {
        f.push(Finding {
            severity: Severity::Warn,
            rule: "world-writable",
            message: format!("{name}: world-writable permissions {:o}", mode & 0o777),
        });
    }
    if meta.len() > 512 * 1024 {
        f.push(Finding {
            severity: Severity::Info,
            rule: "oversized",
            message: format!("{name}: {} bytes (>512KiB)", meta.len()),
        });
    }
    Ok(f)
}

/// Script record summary.
#[derive(Debug, Clone)]
pub struct Script {
    pub path: PathBuf,
    pub interpreter: Interpreter,
    pub executable: bool,
    pub size: u64,
    pub findings: Vec<Finding>,
}

/// Scan a directory for scripts (non-recursive). A "script" is any
/// regular file that is executable OR starts with `#!` OR has a
/// known script extension (.sh .bash .py .pl .rb).
pub fn scan_dir(dir: &Path, audit: bool) -> Vec<Script> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(dir) else {
        return out;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if !p.is_file() {
            continue;
        }
        let Ok(meta) = fs::metadata(&p) else { continue };
        let exec = meta.permissions().mode() & 0o111 != 0;
        let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
        let known_ext = matches!(ext, "sh" | "bash" | "zsh" | "py" | "pl" | "rb");
        // peek first two bytes for shebang
        let has_shebang = fs::File::open(&p)
            .and_then(|mut f| {
                use std::io::Read;
                let mut buf = [0u8; 2];
                f.read_exact(&mut buf).map(|_| buf == *b"#!")
            })
            .unwrap_or(false);
        if !(exec || known_ext || has_shebang) {
            continue;
        }
        let findings = if audit {
            audit_file(&p).unwrap_or_default()
        } else {
            Vec::new()
        };
        let interp = fs::read_to_string(&p)
            .ok()
            .and_then(|t| t.lines().next().map(|l| parse_shebang(l.trim_end())))
            .unwrap_or(Interpreter::None);
        out.push(Script {
            path: p,
            interpreter: interp,
            executable: exec,
            size: meta.len(),
            findings,
        });
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// Default scan dirs.
pub fn default_dirs() -> Vec<PathBuf> {
    if let Ok(x) = std::env::var("SIGMAOS_SCRIPT_DIRS") {
        return x.split(':').map(PathBuf::from).collect();
    }
    vec![
        PathBuf::from("/etc/profile.d"),
        PathBuf::from("/etc/init.d"),
        PathBuf::from("/etc/cron.d"),
        PathBuf::from("/usr/local/bin"),
    ]
}

/// Aggregate report.
pub fn summarize(scripts: &[Script]) -> (usize, usize, usize, usize) {
    // (total, errors, warnings, infos)
    let mut e = 0;
    let mut w = 0;
    let mut i = 0;
    for s in scripts {
        for f in &s.findings {
            match f.severity {
                Severity::Error => e += 1,
                Severity::Warn => w += 1,
                Severity::Info => i += 1,
            }
        }
    }
    (scripts.len(), e, w, i)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shebang_parse() {
        assert_eq!(parse_shebang("#!/bin/sh"), Interpreter::Sh);
        assert_eq!(parse_shebang("#!/bin/bash"), Interpreter::Bash);
        assert_eq!(parse_shebang("#!/usr/bin/env python3"), Interpreter::Python);
        assert_eq!(parse_shebang("#!/usr/bin/perl -w"), Interpreter::Perl);
        assert_eq!(parse_shebang("#!/bin/zsh"), Interpreter::Zsh);
        assert_eq!(parse_shebang("no shebang"), Interpreter::None);
        assert_eq!(
            parse_shebang("#!/opt/custom/tool"),
            Interpreter::Other("tool".into())
        );
    }

    #[test]
    fn bashism_detect() {
        let body = "if [[ -f x ]]; then\n  a=(1 2)\n  local v=1\nfi\n";
        let hits = bashisms(body);
        let rules: Vec<&str> = hits.iter().map(|(r, _)| *r).collect();
        assert!(rules.contains(&"[[ ]]"));
        assert!(rules.contains(&"array assign"));
        assert!(rules.contains(&"local keyword"));
    }

    #[test]
    fn audit_crlf_and_shebang() {
        let tmp = std::env::temp_dir().join("sig-script-test.sh");
        fs::write(&tmp, "#!/bin/sh\r\necho hi\r\n").unwrap();
        let f = audit_file(&tmp).unwrap();
        assert!(f.iter().any(|x| x.rule == "crlf"));
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn audit_no_shebang() {
        let tmp = std::env::temp_dir().join("sig-script-noshebang.sh");
        fs::write(&tmp, "echo hello\n").unwrap();
        let f = audit_file(&tmp).unwrap();
        assert!(f.iter().any(|x| x.rule == "no-shebang"));
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn audit_missing_interp() {
        let tmp = std::env::temp_dir().join("sig-script-badinterp.sh");
        fs::write(&tmp, "#!/nonexistent/definitely-not-here-xyz\n").unwrap();
        let f = audit_file(&tmp).unwrap();
        // Other() has a binary name → checked → not found → warn
        assert!(f.iter().any(|x| x.rule == "missing-interpreter"));
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn scan_finds_scripts() {
        let tmp = std::env::temp_dir().join("sig-script-dir");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("a.sh"), "#!/bin/sh\necho a\n").unwrap();
        fs::write(tmp.join("b.txt"), "just text\n").unwrap();
        // make a.sh executable
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(tmp.join("a.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        let scripts = scan_dir(&tmp, false);
        assert_eq!(scripts.len(), 1);
        assert_eq!(scripts[0].interpreter, Interpreter::Sh);
        let _ = fs::remove_dir_all(&tmp);
    }
}
