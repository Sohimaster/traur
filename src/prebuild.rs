//! Scanning before `makepkg` runs `build()`.
//!
//! The ALPM hook fires at `PreTransaction`, after the AUR helper has already
//! built the package, so a payload in `build()` has run by then. paru runs a
//! `PreBuildCommand` in the package directory before each build and stops when
//! it fails; `traur prebuild` is that command, and `traur setup` installs it.
//! The makepkg wrapper (for yay) calls the same command, so the decision is
//! made in one place.

use crate::coordinator;
use crate::shared::{config, local_scan, output, scoring::Tier};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

/// What the user is asked, and what happens without a terminal.
#[derive(Debug, PartialEq, Eq)]
enum Decision {
    Continue,
    Ask,
    Block,
}

fn decide(tier: Tier) -> Decision {
    match tier {
        Tier::Trusted | Tier::Ok => Decision::Continue,
        Tier::Sketchy | Tier::Suspicious | Tier::Dangerous | Tier::Unknown => Decision::Ask,
        Tier::Malicious => Decision::Block,
    }
}

/// Ask on the controlling terminal. `None` when there is none.
fn ask_tty(question: &str) -> Option<bool> {
    let mut tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty").ok()?;
    write!(tty, "{question} [y/N] ").ok()?;
    tty.flush().ok()?;
    let mut line = String::new();
    std::io::BufReader::new(tty).read_line(&mut line).ok()?;
    Some(matches!(line.trim(), "y" | "Y" | "yes"))
}

/// `traur prebuild [DIR]`: scan the package directory and return 0 to let the
/// build go ahead, 1 to stop it.
pub fn run(dir: Option<String>) -> i32 {
    let dir = PathBuf::from(dir.unwrap_or_else(|| ".".into()));
    // paru sets PKGBASE; the directory name is the fallback.
    let name = std::env::var("PKGBASE").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| {
        dir.canonicalize()
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_else(|| "package".into())
    });

    let cfg = config::load_config();
    if config::is_whitelisted_in(&cfg, &name) {
        eprintln!(":: traur: {name} is allowed (traur allow), not scanned");
        return 0;
    }

    let mut loaded = match local_scan::load_dir(&name, &dir) {
        Ok(l) => l,
        Err(e) => {
            eprintln!(":: traur: cannot read {}: {e}", dir.display());
            return match ask_tty(&format!(":: traur could not scan {name}. Build it anyway?")) {
                Some(true) => 0,
                _ => 1,
            };
        }
    };
    coordinator::enrich_from_git(&mut loaded.context, &dir);
    let result = coordinator::run_analysis(&loaded.context);

    let decision = decide(result.tier);
    if decision == Decision::Continue {
        eprintln!(":: traur: {name} — {} (trust: {}/100)", result.tier, result.score);
        return 0;
    }

    // Show the report on stderr: paru parses nothing here, but yay's
    // makepkg invocations must keep stdout clean.
    output::print_text(&result, true);

    match decision {
        Decision::Block => {
            eprintln!(":: traur: {name} is MALICIOUS; the build was stopped before build() ran.");
            eprintln!("   If you have reviewed it and trust it: traur allow {name}");
            1
        }
        _ => {
            let question = if result.tier == Tier::Unknown {
                format!(":: traur could not conclude for {name} (this is not a verdict). Build it anyway?")
            } else {
                format!(":: traur: {name} is {}. Build it anyway?", result.tier)
            };
            match ask_tty(&question) {
                Some(true) => 0,
                Some(false) => {
                    eprintln!(":: traur: build of {name} stopped");
                    1
                }
                None => {
                    eprintln!(":: traur: {name} is {} and there is no terminal to ask; build stopped", result.tier);
                    1
                }
            }
        }
    }
}

/// The `PreBuildCommand` traur installs.
fn prebuild_command() -> String {
    let exe = if Path::new("/usr/bin/traur").exists() {
        PathBuf::from("/usr/bin/traur")
    } else {
        std::env::current_exe().unwrap_or_else(|_| PathBuf::from("traur"))
    };
    format!("{} prebuild", exe.display())
}

/// Outcome of adding the command to a paru config.
#[derive(Debug, PartialEq, Eq)]
pub enum ParuEdit {
    /// The command is already there.
    AlreadyConfigured,
    /// Another `PreBuildCommand` is set; traur does not replace it.
    Conflict(String),
    /// The new config text.
    Updated(String),
}

/// Add `PreBuildCommand = <cmd>` to the `[bin]` section of a paru config.
pub fn add_prebuild_command(conf: &str, cmd: &str) -> ParuEdit {
    let mut section = String::new();
    for line in conf.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            section = t.to_ascii_lowercase();
            continue;
        }
        if section == "[bin]"
            && let Some((k, v)) = t.split_once('=')
            && k.trim() == "PreBuildCommand"
        {
            let v = v.trim();
            return if v.contains("traur") && v.contains("prebuild") {
                ParuEdit::AlreadyConfigured
            } else {
                ParuEdit::Conflict(v.to_string())
            };
        }
    }

    let entry = format!("PreBuildCommand = {cmd}");
    let mut out = String::new();
    let mut inserted = false;
    for line in conf.lines() {
        out.push_str(line);
        out.push('\n');
        if !inserted && line.trim().eq_ignore_ascii_case("[bin]") {
            out.push_str(&entry);
            out.push('\n');
            inserted = true;
        }
    }
    if !inserted {
        if !out.is_empty() && !out.ends_with("\n\n") {
            out.push('\n');
        }
        out.push_str("[bin]\n");
        out.push_str(&entry);
        out.push('\n');
    }
    ParuEdit::Updated(out)
}

fn in_path(bin: &str) -> bool {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join(bin).is_file()))
        .unwrap_or(false)
}

/// The paru config paru reads for this user: `$PARU_CONF`, the user config,
/// or the system one (which a user config replaces, so it is the template).
fn paru_paths() -> (PathBuf, Option<PathBuf>) {
    if let Some(p) = std::env::var_os("PARU_CONF") {
        return (PathBuf::from(p), None);
    }
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from(".config"));
    (base.join("paru/paru.conf"), Some(PathBuf::from("/etc/paru.conf")))
}

/// `traur setup`: make paru scan before building. Asks before writing.
pub fn setup(yes: bool) -> i32 {
    let mut code = 0;
    let have_paru = in_path("paru");
    let have_yay = in_path("yay");

    if have_paru {
        let (user, system) = paru_paths();
        let current = std::fs::read_to_string(&user).ok();
        let template = current.clone().or_else(|| system.and_then(|s| std::fs::read_to_string(s).ok()));
        match add_prebuild_command(template.as_deref().unwrap_or(""), &prebuild_command()) {
            ParuEdit::AlreadyConfigured => println!("paru: already scans before building ({})", user.display()),
            ParuEdit::Conflict(existing) => {
                println!("paru: {} already sets PreBuildCommand = {existing}", user.display());
                println!("      traur does not replace it. Chain them, for example:");
                println!("      PreBuildCommand = {existing} && {}", prebuild_command());
                code = 1;
            }
            ParuEdit::Updated(text) => {
                println!("paru: add to {}:", user.display());
                println!("      [bin]\n      PreBuildCommand = {}", prebuild_command());
                if current.is_none() {
                    println!("      (the file does not exist; it is created from /etc/paru.conf, which it replaces for you)");
                }
                let ok = yes || ask_tty("Write this change?").unwrap_or(false);
                if ok {
                    if let Some(parent) = user.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    match std::fs::write(&user, text) {
                        Ok(()) => println!("paru: configured. Every AUR build is now scanned before build() runs."),
                        Err(e) => {
                            eprintln!("paru: cannot write {}: {e}", user.display());
                            code = 1;
                        }
                    }
                } else {
                    println!("paru: not changed");
                }
            }
        }
    }

    if have_yay {
        let wrapper = Path::new("/usr/local/bin/makepkg");
        if wrapper.exists() && std::fs::read_to_string(wrapper).is_ok_and(|w| w.contains("traur")) {
            println!("yay: the traur makepkg wrapper is installed");
        } else {
            println!("yay: has no pre-build hook. Install the makepkg wrapper (it only acts inside yay/paru caches):");
            println!("      sudo install -Dm755 /usr/share/traur/makepkg-wrapper.sh /usr/local/bin/makepkg");
        }
    }

    if !have_paru && !have_yay {
        println!("Neither paru nor yay found. The pacman hook still scans before install,");
        println!("but after makepkg has run build(). Scan by hand first: traur scan --dir <package dir>");
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    const CMD: &str = "/usr/bin/traur prebuild";

    #[test]
    fn adds_to_an_existing_bin_section() {
        let conf = "[options]\nBottomUp\n\n[bin]\nSudo = doas\n";
        let ParuEdit::Updated(out) = add_prebuild_command(conf, CMD) else { panic!() };
        assert_eq!(out, "[options]\nBottomUp\n\n[bin]\nPreBuildCommand = /usr/bin/traur prebuild\nSudo = doas\n");
    }

    #[test]
    fn appends_a_bin_section_when_missing() {
        let ParuEdit::Updated(out) = add_prebuild_command("[options]\nBottomUp\n", CMD) else { panic!() };
        assert_eq!(out, "[options]\nBottomUp\n\n[bin]\nPreBuildCommand = /usr/bin/traur prebuild\n");
        let ParuEdit::Updated(out) = add_prebuild_command("", CMD) else { panic!() };
        assert_eq!(out, "[bin]\nPreBuildCommand = /usr/bin/traur prebuild\n");
    }

    #[test]
    fn never_replaces_another_command_and_is_idempotent() {
        let conf = "[bin]\nPreBuildCommand = ~/bin/check\n";
        assert_eq!(add_prebuild_command(conf, CMD), ParuEdit::Conflict("~/bin/check".into()));
        let conf = "[bin]\nPreBuildCommand = /usr/bin/traur prebuild\n";
        assert_eq!(add_prebuild_command(conf, CMD), ParuEdit::AlreadyConfigured);
        // A PreBuildCommand under [options] is not one paru reads.
        let conf = "[options]\nPreBuildCommand = x\n";
        assert!(matches!(add_prebuild_command(conf, CMD), ParuEdit::Updated(_)));
    }

    #[test]
    fn decisions_follow_the_hook() {
        assert_eq!(decide(Tier::Trusted), Decision::Continue);
        assert_eq!(decide(Tier::Ok), Decision::Continue);
        assert_eq!(decide(Tier::Sketchy), Decision::Ask);
        assert_eq!(decide(Tier::Suspicious), Decision::Ask);
        assert_eq!(decide(Tier::Unknown), Decision::Ask);
        assert_eq!(decide(Tier::Dangerous), Decision::Ask);
        assert_eq!(decide(Tier::Malicious), Decision::Block);
    }
}
