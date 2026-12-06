//! Survey real package directories with the command parser.
//!
//! `cargo run --release --example corpus_survey -- <dir-of-package-dirs>...`
//!
//! Prints, per directory set: command-name obfuscation hits, privilege
//! escalation inside PKGBUILD functions, top-level commands in `.install`
//! files, and a histogram of `.install` command names. This is the data the
//! install-script allowlist and the obfuscation gate are calibrated against.
use std::collections::BTreeMap;
use traur::shared::shell_commands::{self, NameForm};

fn main() {
    let mut hist: BTreeMap<String, usize> = BTreeMap::new();
    let (mut pkgs, mut installs) = (0, 0);
    for root in std::env::args().skip(1) {
        let Ok(entries) = std::fs::read_dir(&root) else { continue };
        for e in entries.flatten() {
            let dir = e.path();
            let Ok(pkgbuild) = std::fs::read_to_string(dir.join("PKGBUILD")) else { continue };
            pkgs += 1;
            let name = dir.file_name().unwrap().to_string_lossy().to_string();
            let p = shell_commands::parse(&pkgbuild);
            for c in &p.commands {
                if let NameForm::Obfuscated(why) = c.name_form {
                    println!("OBF   {name}:PKGBUILD:{} [{why}] {}", c.line, c.text);
                }
                let (_, _, w) = c.effective();
                if c.function.is_some() && w.iter().any(|x| matches!(x.as_str(), "sudo" | "doas" | "pkexec" | "run0")) {
                    println!("SUDO  {name}:PKGBUILD:{} {}", c.line, c.text);
                }
            }
            for f in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                let fname = f.file_name().to_string_lossy().to_string();
                if !(fname.ends_with(".install") || fname == "install") { continue }
                let Ok(src) = std::fs::read_to_string(f.path()) else { continue };
                installs += 1;
                let p = shell_commands::parse(&src);
                for c in &p.commands {
                    if let NameForm::Obfuscated(why) = c.name_form {
                        println!("OBF   {name}:{fname}:{} [{why}] {}", c.line, c.text);
                    }
                    if c.function.is_none() {
                        println!("TOP   {name}:{fname}:{} {}", c.line, c.text);
                    }
                    let (eff, _, _) = c.effective();
                    let key = if p.functions.contains(&eff) { "<own-function>".to_string() } else { eff };
                    *hist.entry(key).or_default() += 1;
                }
            }
        }
    }
    println!("== {pkgs} PKGBUILDs, {installs} install scripts");
    let mut v: Vec<_> = hist.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1));
    for (k, n) in v { println!("HIST  {n:5} {k}"); }
}
