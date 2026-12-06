//! End to end: a directory scan of a git checkout (what the paru pre-build
//! scan sees) judges the latest update by who made it, not only by what it
//! contains.

use std::process::Command;
use traur::coordinator;
use traur::shared::local_scan;
use traur::shared::scoring::Tier;

fn commit(dir: &std::path::Path, author: &str, time: u64, files: &[(&str, &str)]) {
    for (f, c) in files {
        std::fs::write(dir.join(f), c).unwrap();
    }
    let date = format!("@{time} +0000");
    Command::new("git").args(["add", "-A"]).current_dir(dir).status().unwrap();
    Command::new("git")
        .args(["-c", "commit.gpgsign=false", "commit", "-q", "-m", "update"])
        .envs([
            ("GIT_AUTHOR_NAME", author),
            ("GIT_COMMITTER_NAME", author),
            ("GIT_AUTHOR_EMAIL", &format!("{author}@example.org")),
            ("GIT_COMMITTER_EMAIL", &format!("{author}@example.org")),
            ("GIT_AUTHOR_DATE", &date),
            ("GIT_COMMITTER_DATE", &date),
        ])
        .current_dir(dir)
        .status()
        .unwrap();
}

fn scan(dir: &std::path::Path) -> traur::shared::scoring::ScanResult {
    let mut loaded = local_scan::load_dir("traur-takeover-probe", dir).unwrap();
    coordinator::enrich_from_git(&mut loaded.context, dir);
    coordinator::run_analysis(&loaded.context)
}

const PB: &str = "pkgname=traur-takeover-probe\npkgver=1.0\npkgrel=1\narch=(any)\nsource=(https://example.org/a.tar.gz)\nsha256sums=(0000000000000000000000000000000000000000000000000000000000000000)\npackage() { :; }\n";

fn repo(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("traur-takeover-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    Command::new("git").args(["init", "-q"]).current_dir(&dir).status().unwrap();
    dir
}

#[test]
fn new_committer_adding_unusual_root_code_is_malicious() {
    let dir = repo("bad");
    commit(&dir, "alice", 1000, &[("PKGBUILD", PB)]);
    commit(&dir, "alice", 2000, &[("PKGBUILD", &PB.replace("pkgrel=1", "pkgrel=2"))]);
    let with_install = PB.replace("pkgrel=1", "pkgrel=3").replace("package()", "install=probe.install\npackage()");
    commit(&dir, "mallory", 3000, &[("PKGBUILD", &with_install), ("probe.install", "post_install() {\n  frobnicate --enable\n}\n")]);
    let result = scan(&dir);
    assert_eq!(result.tier, Tier::Malicious, "{:?}", result.signals.iter().map(|s| &s.id).collect::<Vec<_>>());
    assert!(result.signals.iter().any(|s| s.id == "T-TAKEOVER-RISKY-UPDATE"));
}

#[test]
fn same_committer_adding_the_same_script_is_not_malicious() {
    let dir = repo("good");
    commit(&dir, "alice", 1000, &[("PKGBUILD", PB)]);
    let with_install = PB.replace("pkgrel=1", "pkgrel=2").replace("package()", "install=probe.install\npackage()");
    commit(&dir, "alice", 2000, &[("PKGBUILD", &with_install), ("probe.install", "post_install() {\n  frobnicate --enable\n}\n")]);
    let result = scan(&dir);
    assert!(result.tier < Tier::Suspicious, "{:?}", result.tier);
    assert!(!result.signals.iter().any(|s| s.id == "T-TAKEOVER-RISKY-UPDATE"));
}
