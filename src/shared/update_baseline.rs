//! What changed since the version the user actually has.
//!
//! Attacks on the AUR arrive as updates: an orphaned package is adopted and the
//! next commit adds an install script (Atomic Arch), a hook, or a committed
//! binary. Comparing only the last commit misses a payload split over two
//! commits, and comparing nothing misses that the hands changed at all. This
//! module finds the commit matching the installed version and summarises what
//! changed since then: who committed, which install-time commands are new,
//! which hooks and executables were added or changed.
//!
//! When the package is not installed (a new install, the bench, a corpus
//! scan) the previous commit stands in for the baseline.
//!
//! Git runs only in repositories traur or the AUR helper cloned, with
//! `core.fsmonitor` and hooks disabled.

use crate::shared::local_scan::{self, CommittedFile};
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

/// The installed copy of a package, from pacman's local database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    /// `[epoch:]pkgver-pkgrel`.
    pub version: String,
    /// `%BUILDDATE%`: when the installed package was built.
    pub build_date: u64,
}

/// pacman's local database.
pub const PACMAN_LOCAL_DB: &str = "/var/lib/pacman/local";

/// The installed version of `name`, if any.
pub fn installed(name: &str) -> Option<Installed> {
    installed_in(Path::new(PACMAN_LOCAL_DB), name)
}

/// Like [`installed`], reading the database at `db`.
pub fn installed_in(db: &Path, name: &str) -> Option<Installed> {
    let prefix = format!("{name}-");
    for entry in std::fs::read_dir(db).ok()?.flatten() {
        let file_name = entry.file_name();
        let Some(dir) = file_name.to_str() else { continue };
        if !dir.starts_with(&prefix) {
            continue;
        }
        let Ok(desc) = std::fs::read_to_string(entry.path().join("desc")) else { continue };
        let field = |key: &str| -> Option<String> {
            let mut lines = desc.lines();
            while let Some(l) = lines.next() {
                if l == key {
                    return lines.next().map(str::to_string);
                }
            }
            None
        };
        if field("%NAME%").as_deref() != Some(name) {
            continue;
        }
        return Some(Installed {
            version: field("%VERSION%")?,
            build_date: field("%BUILDDATE%").and_then(|d| d.parse().ok()).unwrap_or(0),
        });
    }
    None
}

/// Changes between the baseline and the current revision.
#[derive(Debug, Clone, Default)]
pub struct UpdateBaseline {
    /// Human description: `installed 1.2-1 (abc1234)` or `previous commit`.
    pub label: String,
    /// Whether the baseline is the version the user has installed.
    pub from_installed: bool,
    /// Whether the installed version is already the current revision.
    pub up_to_date: bool,
    /// PKGBUILD at the baseline.
    pub pkgbuild: Option<String>,
    /// Commit authors after the baseline who never committed at or before it.
    pub new_authors: Vec<String>,
    /// The package had no install script at the baseline and has one now.
    pub install_added: bool,
    /// Install-time commands that did not exist at the baseline.
    pub new_install_commands: Vec<String>,
    /// `.hook` files added or changed since the baseline.
    pub changed_hooks: Vec<String>,
    /// Committed native executables added or changed since the baseline.
    pub changed_executables: Vec<String>,
    /// AUR maintainer recorded for the installed version, if it differs now:
    /// `(recorded, current)`. Filled in by the coordinator.
    pub maintainer_change: Option<(String, String)>,
}

/// `git` in `repo` with every config-driven command execution switched off:
/// no fsmonitor, hooks, pager or signature verification (`gpg.program`).
pub fn git(repo: &Path) -> Command {
    let mut c = Command::new("git");
    c.args([
        "-c", "core.fsmonitor=false",
        "-c", "core.hooksPath=/dev/null",
        "-c", "log.showSignature=false",
        "-c", "core.pager=cat",
        "--no-pager",
    ])
        .current_dir(repo)
        .env("GIT_TERMINAL_PROMPT", "0");
    c
}

fn git_out(repo: &Path, args: &[&str]) -> Option<String> {
    let out = git(repo).args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// File at `rev`, if it exists there.
fn show(repo: &Path, rev: &str, path: &str) -> Option<String> {
    git_out(repo, &["show", &format!("{rev}:{path}")])
}

struct Commit {
    hash: String,
    time: u64,
    author: String,
    email: String,
}

fn commits(repo: &Path) -> Vec<Commit> {
    let Some(out) = git_out(repo, &["log", "--format=%H%x1f%ct%x1f%an%x1f%ae"]) else {
        return Vec::new();
    };
    out.lines()
        .filter_map(|l| {
            let mut f = l.split('\u{1f}');
            Some(Commit {
                hash: f.next()?.to_string(),
                time: f.next()?.parse().ok()?,
                author: f.next()?.to_string(),
                email: f.next()?.to_string(),
            })
        })
        .collect()
}

/// `[epoch:]pkgver-pkgrel` from a `.SRCINFO`.
fn srcinfo_version(srcinfo: &str) -> Option<String> {
    let get = |key: &str| {
        srcinfo.lines().find_map(|l| {
            let (k, v) = l.trim().split_once(" = ")?;
            (k == key).then(|| v.trim().to_string())
        })
    };
    let ver = format!("{}-{}", get("pkgver")?, get("pkgrel")?);
    Some(match get("epoch") {
        Some(e) if e != "0" => format!("{e}:{ver}"),
        _ => ver,
    })
}

/// Install-time command names in the install scripts a PKGBUILD declares,
/// read through `read`. Functions the scripts define are not commands.
fn install_commands(pkgbuild: &str, read: impl Fn(&str) -> Option<String>) -> Option<BTreeSet<String>> {
    let mut names = local_scan::install_declarations(pkgbuild);
    if names.is_empty() {
        names.push("install".to_string());
    }
    let scripts: Vec<String> = names.iter().filter_map(|n| read(n)).collect();
    if scripts.is_empty() {
        return None;
    }
    let mut out = BTreeSet::new();
    for s in scripts {
        let parsed = crate::shared::shell_commands::parse(&crate::shared::shell_commands::resolve_constants(&s));
        for c in &parsed.commands {
            let (eff, _, _) = c.effective();
            if !eff.is_empty() && !parsed.functions.contains(&eff) && !matches!(eff.as_str(), "{" | "}") {
                out.insert(eff);
            }
        }
    }
    Some(out)
}

/// Compute what changed in `repo` (checked out at the current revision)
/// since the installed version, or since the previous commit.
pub fn compute(
    repo: &Path,
    current_pkgbuild: &str,
    committed: &[CommittedFile],
    installed: Option<&Installed>,
) -> Option<UpdateBaseline> {
    let history = commits(repo);
    if history.is_empty() {
        return None;
    }

    let (idx, label, from_installed) = match installed {
        Some(inst) => {
            let by_version = history.iter().position(|c| {
                show(repo, &c.hash, ".SRCINFO").and_then(|s| srcinfo_version(&s)).as_deref()
                    == Some(inst.version.as_str())
            });
            // `-git` packages compute pkgver at build time, so the version
            // never appears in `.SRCINFO`: fall back to the last commit before
            // the installed package was built.
            let by_date = || {
                (inst.build_date > 0)
                    .then(|| history.iter().position(|c| c.time <= inst.build_date))
                    .flatten()
            };
            let i = by_version.or_else(by_date)?;
            (i, format!("installed {} ({})", inst.version, &history[i].hash[..7.min(history[i].hash.len())]), true)
        }
        None if history.len() >= 2 => (1, "previous commit".to_string(), false),
        None => return None,
    };

    let base = &history[idx].hash;
    let mut out = UpdateBaseline {
        label,
        from_installed,
        up_to_date: idx == 0,
        pkgbuild: show(repo, base, "PKGBUILD"),
        ..Default::default()
    };
    if idx == 0 {
        return Some(out);
    }

    // Authors after the baseline who never appear at or before it. Name or
    // email matching either counts as the same person.
    let before: Vec<&Commit> = history[idx..].iter().collect();
    let mut seen = BTreeSet::new();
    for c in &history[..idx] {
        let known = before.iter().any(|b| b.author == c.author || (!c.email.is_empty() && b.email == c.email));
        if !known && seen.insert(c.author.clone()) {
            out.new_authors.push(c.author.clone());
        }
    }

    let changed: BTreeSet<String> = git_out(repo, &["diff", "--name-only", base, "HEAD"])
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect();
    out.changed_hooks = changed.iter().filter(|p| p.ends_with(".hook")).cloned().collect();
    out.changed_executables = committed
        .iter()
        .filter(|f| f.kind.is_native_executable() && changed.contains(&f.name))
        .map(|f| f.name.clone())
        .collect();

    let now = install_commands(current_pkgbuild, |n| show(repo, "HEAD", n));
    let then = out
        .pkgbuild
        .as_deref()
        .and_then(|pb| install_commands(pb, |n| show(repo, base, n)));
    match (now, then) {
        (Some(now), None) => {
            out.install_added = true;
            out.new_install_commands = now.into_iter().collect();
        }
        (Some(now), Some(then)) => {
            out.new_install_commands = now.difference(&then).cloned().collect();
        }
        _ => {}
    }
    Some(out)
}

/// The AUR maintainer recorded for each package at the version the user has
/// installed. Git author names are whatever the pusher typed; the AUR
/// maintainer field is not, so a change in it is the more reliable sign that
/// the package changed hands.
pub mod maintainers {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn path() -> PathBuf {
        crate::shared::cache::git_cache_dir()
            .parent()
            .map(|p| p.join("maintainers.tsv"))
            .unwrap_or_else(|| PathBuf::from("/tmp/traur-maintainers.tsv"))
    }

    fn load() -> BTreeMap<String, String> {
        std::fs::read_to_string(path())
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.split_once('\t'))
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    /// Recorded maintainer of `package`.
    pub fn recorded(package: &str) -> Option<String> {
        load().remove(package)
    }

    /// Record `maintainer` for `package`. Best effort: a read-only cache only
    /// loses the comparison, never the scan.
    pub fn record(package: &str, maintainer: &str) {
        let mut all = load();
        if all.get(package).map(String::as_str) == Some(maintainer) {
            return;
        }
        all.insert(package.to_string(), maintainer.to_string());
        let body: String = all.iter().map(|(k, v)| format!("{k}\t{v}\n")).collect();
        let p = path();
        let tmp = p.with_extension("tsv.tmp");
        if std::fs::write(&tmp, body).is_ok() {
            let _ = std::fs::rename(&tmp, &p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::local_scan::FileKind;

    struct Repo(std::path::PathBuf);

    impl Repo {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("traur-baseline-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Command::new("git").args(["init", "-q"]).current_dir(&dir).status().unwrap();
            Repo(dir)
        }
        fn commit(&self, author: &str, time: u64, files: &[(&str, &str)]) {
            for (f, c) in files {
                std::fs::write(self.0.join(f), c).unwrap();
            }
            Command::new("git").args(["add", "-A"]).current_dir(&self.0).status().unwrap();
            let date = format!("@{time} +0000");
            Command::new("git")
                .args(["-c", "commit.gpgsign=false", "commit", "-q", "-m", "x"])
                .env("GIT_AUTHOR_NAME", author)
                .env("GIT_AUTHOR_EMAIL", format!("{author}@example.org"))
                .env("GIT_COMMITTER_NAME", author)
                .env("GIT_COMMITTER_EMAIL", format!("{author}@example.org"))
                .env("GIT_AUTHOR_DATE", &date)
                .env("GIT_COMMITTER_DATE", &date)
                .current_dir(&self.0)
                .status()
                .unwrap();
        }
    }

    fn srcinfo(v: &str) -> String {
        let (ver, rel) = v.split_once('-').unwrap();
        format!("pkgbase = foo\n\tpkgver = {ver}\n\tpkgrel = {rel}\n")
    }

    const PB: &str = "pkgname=foo\npackage() { :; }\n";
    const PB_INSTALL: &str = "pkgname=foo\ninstall=foo.install\npackage() { :; }\n";

    #[test]
    fn atomic_arch_takeover_after_the_installed_version_is_summarised() {
        let r = Repo::new("atomic");
        r.commit("alice", 1000, &[("PKGBUILD", PB), (".SRCINFO", &srcinfo("1.0-1"))]);
        r.commit("alice", 2000, &[(".SRCINFO", &srcinfo("1.1-1"))]);
        // Split over two commits so the last commit alone looks harmless.
        r.commit("mallory", 3000, &[("PKGBUILD", PB_INSTALL), ("foo.install", "post_install() {\n  npm install atomic-lockfile\n}\n"), (".SRCINFO", &srcinfo("1.1-2"))]);
        r.commit("mallory", 4000, &[(".SRCINFO", &srcinfo("1.1-3"))]);

        let inst = Installed { version: "1.1-1".into(), build_date: 2100 };
        let b = compute(&r.0, PB_INSTALL, &[], Some(&inst)).unwrap();
        assert!(b.from_installed && !b.up_to_date);
        assert!(b.label.starts_with("installed 1.1-1"), "{}", b.label);
        assert_eq!(b.new_authors, vec!["mallory"]);
        assert!(b.install_added);
        assert_eq!(b.new_install_commands, vec!["npm"]);
        assert_eq!(b.pkgbuild.as_deref(), Some(PB));
    }

    #[test]
    fn git_package_falls_back_to_build_date_and_reports_changed_binaries_and_hooks() {
        let r = Repo::new("gitpkg");
        r.commit("alice", 1000, &[("PKGBUILD", PB), (".SRCINFO", &srcinfo("r1.abc-1"))]);
        r.commit("bob", 5000, &[("optimizer", "\u{7f}ELF\u{0}"), ("x.hook", "[Action]\nExec=/usr/bin/true\n")]);
        let committed = vec![CommittedFile { name: "optimizer".into(), size: 5, kind: FileKind::Elf }];
        // Installed version was computed by pkgver(), so it is not in .SRCINFO.
        let inst = Installed { version: "r57.deadbee-1".into(), build_date: 2000 };
        let b = compute(&r.0, PB, &committed, Some(&inst)).unwrap();
        assert_eq!(b.new_authors, vec!["bob"]);
        assert_eq!(b.changed_executables, vec!["optimizer"]);
        assert_eq!(b.changed_hooks, vec!["x.hook"]);
    }

    #[test]
    fn same_maintainer_routine_update_reports_nothing_new() {
        let r = Repo::new("routine");
        r.commit("alice", 1000, &[("PKGBUILD", PB_INSTALL), ("foo.install", "post_install() {\n  systemctl daemon-reload\n}\n"), (".SRCINFO", &srcinfo("1.0-1"))]);
        r.commit("alice", 2000, &[("foo.install", "post_install() {\n  systemctl daemon-reload\n  echo hi\n}\n"), (".SRCINFO", &srcinfo("1.1-1"))]);
        let b = compute(&r.0, PB_INSTALL, &[], Some(&Installed { version: "1.0-1".into(), build_date: 0 })).unwrap();
        assert!(b.new_authors.is_empty());
        assert!(!b.install_added);
        assert_eq!(b.new_install_commands, vec!["echo"]);
    }

    #[test]
    fn not_installed_uses_the_previous_commit_and_up_to_date_reports_nothing() {
        let r = Repo::new("prev");
        r.commit("alice", 1000, &[("PKGBUILD", PB), (".SRCINFO", &srcinfo("1.0-1"))]);
        r.commit("bob", 2000, &[(".SRCINFO", &srcinfo("1.0-2"))]);
        let b = compute(&r.0, PB, &[], None).unwrap();
        assert!(!b.from_installed);
        assert_eq!(b.label, "previous commit");
        assert_eq!(b.new_authors, vec!["bob"]);

        let b = compute(&r.0, PB, &[], Some(&Installed { version: "1.0-2".into(), build_date: 0 })).unwrap();
        assert!(b.up_to_date && b.new_authors.is_empty());
    }

    #[test]
    fn reads_the_local_pacman_database() {
        let db = std::env::temp_dir().join(format!("traur-localdb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&db);
        for (dir, name, ver) in [("foo-1.2-3", "foo", "1.2-3"), ("foo-bar-2.0-1", "foo-bar", "2.0-1")] {
            std::fs::create_dir_all(db.join(dir)).unwrap();
            std::fs::write(db.join(dir).join("desc"), format!("%NAME%\n{name}\n\n%VERSION%\n{ver}\n\n%BUILDDATE%\n1700000000\n")).unwrap();
        }
        assert_eq!(installed_in(&db, "foo"), Some(Installed { version: "1.2-3".into(), build_date: 1700000000 }));
        assert_eq!(installed_in(&db, "foo-bar").unwrap().version, "2.0-1");
        assert_eq!(installed_in(&db, "baz"), None);
    }

    #[test]
    fn srcinfo_epoch_is_part_of_the_version() {
        assert_eq!(srcinfo_version("\tpkgver = 1.0\n\tpkgrel = 2\n\tepoch = 1\n").as_deref(), Some("1:1.0-2"));
        assert_eq!(srcinfo_version("\tpkgver = 1.0\n\tpkgrel = 2\n").as_deref(), Some("1.0-2"));
    }
}
