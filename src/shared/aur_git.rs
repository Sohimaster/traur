use crate::shared::models::GitCommit;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

static FETCH_GATE: std::sync::Mutex<Option<Instant>> = std::sync::Mutex::new(None);

fn pace_fetch() {
    let mut last = FETCH_GATE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(previous) = *last {
        std::thread::sleep(Duration::from_secs(1).saturating_sub(previous.elapsed()));
    }
    *last = Some(Instant::now());
}

const AUR_GIT_BASE: &str = "https://aur.archlinux.org";
const GIT_TIMEOUT: Duration = Duration::from_secs(30);

/// Clone or update the AUR git repo for a package. Returns the local path.
pub fn ensure_repo(package_base: &str, cache_dir: &str) -> Result<PathBuf, String> {
    ensure_repo_from(AUR_GIT_BASE, package_base, cache_dir)
}

/// [`ensure_repo`] against an arbitrary git base URL (tests use `file://`).
///
/// The returned clone is always the remote's current revision, or an error.
/// It is never a stale cache: the hook scans *before* pacman installs, so a
/// scan of last week's PKGBUILD while the helper installs today's would be a
/// fail-open exactly where an orphan-takeover update lands. An error makes the
/// hook block (fail closed) and the CLI report the scan as failed.
pub fn ensure_repo_from(
    git_base: &str,
    package_base: &str,
    cache_dir: &str,
) -> Result<PathBuf, String> {
    if package_base.is_empty()
        || !package_base
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+' | '@'))
        || package_base.contains("..")
    {
        return Err(format!("invalid package name: {package_base}"));
    }

    pace_fetch();
    let repo_path = PathBuf::from(cache_dir).join(package_base);

    // A clone interrupted by the timeout leaves `.git` with no commit. Reusing
    // it would make every later scan inconclusive (or worse, stale), so it is
    // discarded and cloned again.
    if repo_path.join(".git").exists() && !has_head(&repo_path) {
        std::fs::remove_dir_all(&repo_path)
            .map_err(|e| format!("cannot remove broken cached clone: {e}"))?;
    }

    if repo_path.join(".git").exists() {
        // fetch + hard reset, not `pull --ff-only`: Arch cleans up malware by
        // force-pushing, which a fast-forward pull refuses.
        let fetch = run_with_timeout(
            Command::new("git")
                .args(["fetch", "--quiet", "--depth=50", "origin", "HEAD"])
                .current_dir(&repo_path),
        )
        .map_err(|e| format!("could not update cached clone of {package_base}: {e}"))?;
        if !fetch.status.success() {
            return Err(format!(
                "could not update cached clone of {package_base}: {}",
                String::from_utf8_lossy(&fetch.stderr).trim()
            ));
        }
        let reset = run_with_timeout(
            Command::new("git")
                .args(["reset", "--quiet", "--hard", "FETCH_HEAD"])
                .current_dir(&repo_path),
        )
        .map_err(|e| format!("could not update cached clone of {package_base}: {e}"))?;
        if !reset.status.success() {
            return Err(format!(
                "could not update cached clone of {package_base}: {}",
                String::from_utf8_lossy(&reset.stderr).trim()
            ));
        }
    } else {
        let url = format!("{git_base}/{package_base}.git");
        let output = run_with_timeout(
            Command::new("git")
                .args(["clone", "--quiet", "--depth=50", &url, repo_path.to_str().unwrap()]),
        );
        let failed = match &output {
            Ok(o) if o.status.success() => None,
            Ok(o) => Some(String::from_utf8_lossy(&o.stderr).to_string()),
            Err(e) => Some(e.clone()),
        };
        if let Some(stderr) = failed {
            // Never leave a half-written clone behind for the next scan.
            let _ = std::fs::remove_dir_all(&repo_path);
            return Err(format!("git clone failed: {stderr}"));
        }
    }

    Ok(repo_path)
}

/// Whether the repository has a resolvable `HEAD` commit.
fn has_head(repo_path: &std::path::Path) -> bool {
    Command::new("git")
        .args(["rev-parse", "--verify", "--quiet", "HEAD^{commit}"])
        .current_dir(repo_path)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Run a command with a timeout. Kills the process if it exceeds GIT_TIMEOUT.
fn run_with_timeout(cmd: &mut Command) -> Result<Output, String> {
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn git: {e}"))?;

    let start = Instant::now();

    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                return child
                    .wait_with_output()
                    .map_err(|e| format!("git failed: {e}"));
            }
            Ok(None) => {
                if start.elapsed() > GIT_TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "git operation timed out after {}s",
                        GIT_TIMEOUT.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(e) => return Err(format!("failed to wait for git: {e}")),
        }
    }
}

/// Read PKGBUILD content from a cloned repo.
pub fn read_pkgbuild(repo_path: &std::path::Path) -> Result<String, String> {
    std::fs::read_to_string(repo_path.join("PKGBUILD"))
        .map_err(|e| format!("Failed to read PKGBUILD: {e}"))
}

/// Parse git log into structured commits.
pub fn read_git_log(repo_path: &std::path::Path, max_commits: usize) -> Vec<GitCommit> {
    let output = Command::new("git")
        .args([
            "log",
            &format!("-{max_commits}"),
            "--format=%H%n%an%n%at%n%s%n---END---",
        ])
        .current_dir(repo_path)
        .output();

    let Ok(output) = output else {
        return Vec::new();
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut commits = Vec::new();

    let mut lines = stdout.lines().peekable();
    while lines.peek().is_some() {
        // hash
        match lines.next() {
            Some(h) if !h.is_empty() => {}
            _ => break,
        };
        let author = lines.next().unwrap_or("").to_string();
        let timestamp: u64 = lines.next().unwrap_or("0").parse().unwrap_or(0);
        // message
        let _ = lines.next();

        // Skip the ---END--- delimiter
        while let Some(line) = lines.peek() {
            if *line == "---END---" {
                lines.next();
                break;
            }
            lines.next();
        }

        commits.push(GitCommit {
            author,
            timestamp,
            diff: None,
        });
    }

    commits
}

/// Read the PKGBUILD content at a specific git revision (e.g., "HEAD~1").
pub fn read_pkgbuild_at_revision(repo_path: &std::path::Path, revision: &str) -> Option<String> {
    let output = Command::new("git")
        .args(["show", &format!("{revision}:PKGBUILD")])
        .current_dir(repo_path)
        .output()
        .ok()?;

    if output.status.success() {
        Some(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        None
    }
}

/// Get the diff of the most recent commit.
pub fn get_latest_diff(repo_path: &std::path::Path) -> Option<String> {
    let output = Command::new("git")
        .args(["diff", "HEAD~1..HEAD"])
        .current_dir(repo_path)
        .output()
        .ok()?;

    if output.status.success() {
        Some(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_path_traversal() {
        assert!(ensure_repo("../../etc/shadow", "/tmp").is_err());
    }

    #[test]
    fn rejects_slash() {
        assert!(ensure_repo("foo/bar", "/tmp").is_err());
    }

    #[test]
    fn rejects_empty() {
        assert!(ensure_repo("", "/tmp").is_err());
    }

    #[test]
    fn accepts_valid_package_name() {
        // Should pass validation — may succeed or fail on clone, but not on validation
        if let Err(e) = ensure_repo("yay", "/tmp/traur-test-nonexistent") {
            assert!(!e.contains("invalid package name"), "valid name rejected: {e}");
        }
    }

    // ---- cache freshness: a scan must never run on a stale clone ----

    fn git(dir: &std::path::Path, args: &[&str]) {
        let out = Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"])
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// A bare "AUR" remote at `<root>/remote/<name>.git` with one commit.
    fn fake_aur(name: &str) -> (PathBuf, PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "traur-git-test-{}-{}",
            name,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let work = root.join("work");
        std::fs::create_dir_all(&work).unwrap();
        git(&work, &["init", "-q", "-b", "master"]);
        std::fs::write(work.join("PKGBUILD"), "pkgver=1\n").unwrap();
        git(&work, &["add", "."]);
        git(&work, &["commit", "-qm", "v1"]);
        let remote = root.join("remote");
        std::fs::create_dir_all(&remote).unwrap();
        git(&root, &["clone", "-q", "--bare", work.to_str().unwrap(), remote.join(format!("{name}.git")).to_str().unwrap()]);
        git(&work, &["remote", "add", "origin", remote.join(format!("{name}.git")).to_str().unwrap()]);
        (root, work)
    }

    fn base_url(root: &std::path::Path) -> String {
        format!("file://{}", root.join("remote").display())
    }

    #[test]
    fn cached_clone_follows_a_new_commit() {
        let (root, work) = fake_aur("advance");
        let cache = root.join("cache");
        let repo = ensure_repo_from(&base_url(&root), "advance", cache.to_str().unwrap()).unwrap();
        std::fs::write(work.join("PKGBUILD"), "pkgver=2\n").unwrap();
        git(&work, &["commit", "-qam", "v2"]);
        git(&work, &["push", "-q", "origin", "master"]);
        ensure_repo_from(&base_url(&root), "advance", cache.to_str().unwrap()).unwrap();
        assert_eq!(read_pkgbuild(&repo).unwrap(), "pkgver=2\n");
    }

    #[test]
    fn cached_clone_follows_a_force_push() {
        // Arch removes malware by force-pushing a clean commit; a fast-forward
        // pull fails on that, which used to leave the malicious revision cached.
        let (root, work) = fake_aur("forced");
        let cache = root.join("cache");
        let repo = ensure_repo_from(&base_url(&root), "forced", cache.to_str().unwrap()).unwrap();
        std::fs::write(work.join("PKGBUILD"), "pkgver=clean\n").unwrap();
        git(&work, &["commit", "-q", "--amend", "-am", "clean"]);
        git(&work, &["push", "-q", "-f", "origin", "master"]);
        ensure_repo_from(&base_url(&root), "forced", cache.to_str().unwrap()).unwrap();
        assert_eq!(read_pkgbuild(&repo).unwrap(), "pkgver=clean\n");
    }

    #[test]
    fn failed_update_is_an_error_not_a_stale_scan() {
        let (root, _work) = fake_aur("offline");
        let cache = root.join("cache");
        ensure_repo_from(&base_url(&root), "offline", cache.to_str().unwrap()).unwrap();
        std::fs::remove_dir_all(root.join("remote")).unwrap();
        let err = ensure_repo_from(&base_url(&root), "offline", cache.to_str().unwrap())
            .expect_err("a clone that could not be refreshed must not be scanned");
        assert!(err.contains("update"), "{err}");
    }

    #[test]
    fn broken_cached_clone_is_replaced() {
        let (root, _work) = fake_aur("broken");
        let cache = root.join("cache");
        // An interrupted clone: `.git` exists, no commits.
        let dir = cache.join("broken");
        std::fs::create_dir_all(&dir).unwrap();
        git(&dir, &["init", "-q"]);
        let repo = ensure_repo_from(&base_url(&root), "broken", cache.to_str().unwrap()).unwrap();
        assert_eq!(read_pkgbuild(&repo).unwrap(), "pkgver=1\n");
    }

    #[test]
    fn accepts_complex_valid_name() {
        if let Err(e) = ensure_repo("lib32-mesa+utils", "/tmp/traur-test-nonexistent") {
            assert!(!e.contains("invalid package name"), "valid name rejected: {e}");
        }
    }
}
