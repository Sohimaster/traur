use crate::features::Feature;
use crate::shared::models::PackageContext;
use crate::shared::scoring::{Signal, SignalCategory, SignalRole};
use regex::Regex;
use std::sync::LazyLock;

static HAS_CHECKSUMS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^(md5|sha1|sha224|sha256|sha384|sha512|b2)sums(_[a-zA-Z0-9_]+)?\s*=").unwrap()
});

static WEAK_CHECKSUMS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^(md5|sha1)sums=").unwrap()
});

static STRONG_CHECKSUMS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^(sha(256|384|512)|b2)sums=").unwrap()
});

static CHECKSUM_ARRAY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?ms)^(md5|sha\d+|b2)sums=\((.*?)\)").unwrap()
});

static ENTRY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"'([^']*)'").unwrap()
});

static TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"['"][^'"]*['"]|[^\s'")()]+"#).unwrap()
});

pub struct ChecksumAnalysis;

impl Feature for ChecksumAnalysis {
    fn analyze(&self, ctx: &PackageContext) -> Vec<Signal> {
        let Some(ref content) = ctx.pkgbuild_content else {
            return Vec::new();
        };

        let mut signals = Vec::new();
        let is_vcs = ctx.name.ends_with("-git")
            || ctx.name.ends_with("-svn")
            || ctx.name.ends_with("-hg")
            || ctx.name.ends_with("-bzr");

        // Check for any checksum arrays
        if !HAS_CHECKSUMS_RE.is_match(content) && !is_vcs {
            signals.push(Signal {
                id: "P-NO-CHECKSUMS".to_string(),
                category: SignalCategory::Pkgbuild,
                role: SignalRole::Fact,
                points: 30,
                description: "No checksum array found in PKGBUILD".to_string(),
                is_override_gate: false,
                matched_line: None,
            });
        }

        // Check if all checksums are SKIP (only flag for non-VCS)
        if !is_vcs && has_all_skip_checksums(content) {
            signals.push(Signal {
                id: "P-SKIP-ALL".to_string(),
                category: SignalCategory::Pkgbuild,
                role: SignalRole::Fact,
                points: 25,
                description: "All checksums are SKIP (no integrity verification)".to_string(),
                is_override_gate: false,
                matched_line: None,
            });
        }

        // Check for weak checksums (md5 or sha1) without stronger alternative
        if WEAK_CHECKSUMS_RE.is_match(content) && !STRONG_CHECKSUMS_RE.is_match(content) {
            signals.push(Signal {
                id: "P-WEAK-CHECKSUMS".to_string(),
                category: SignalCategory::Pkgbuild,
                role: SignalRole::Fact,
                points: 10,
                description: "Using weak checksums (md5/sha1) without stronger alternative"
                    .to_string(),
                is_override_gate: false,
                matched_line: None,
            });
        }

        // Check source count vs checksum count mismatch (including arch-specific arrays)
        'outer: for suffix in find_array_suffixes(content) {
            let source_name = format!("source{suffix}");
            let src_count = count_array_entries(content, &source_name);
            if src_count > 0 {
                for algo in &["md5sums", "sha256sums", "sha512sums", "b2sums"] {
                    let checksum_name = format!("{algo}{suffix}");
                    let cksum_count = count_array_entries(content, &checksum_name);
                    if cksum_count > 0 && cksum_count != src_count {
                        signals.push(Signal {
                            id: "P-CHECKSUM-MISMATCH".to_string(),
                            category: SignalCategory::Pkgbuild,
                            role: SignalRole::Fact,
                            points: 25,
                            description: format!(
                                "checksum count mismatch: {source_name} has {src_count} entries but {checksum_name} has {cksum_count}"
                            ),
                            is_override_gate: false,
                            matched_line: None,
                        });
                        break 'outer;
                    }
                }
            }
        }

        signals
    }
}

/// Check if the package has checksum arrays where ALL entries are 'SKIP'.
fn has_all_skip_checksums(content: &str) -> bool {
    let mut found_any = false;

    for caps in CHECKSUM_ARRAY_RE.captures_iter(content) {
        let body = &caps[2];
        let entries: Vec<&str> = ENTRY_RE
            .captures_iter(body)
            .map(|c| c.get(1).unwrap().as_str())
            .collect();

        if entries.is_empty() {
            continue;
        }

        found_any = true;

        // If any array has a non-SKIP entry, the package has real checksums
        if entries.iter().any(|e| *e != "SKIP") {
            return false;
        }
    }

    found_any
}

/// Find all source array suffixes (e.g. "", "_x86_64", "_i686").
fn find_array_suffixes(content: &str) -> Vec<String> {
    let re = Regex::new(r"(?m)^source(_[a-zA-Z0-9_]+)?\s*=\s*\(").unwrap();
    re.captures_iter(content)
        .map(|c| c.get(1).map_or(String::new(), |m| m.as_str().to_string()))
        .collect()
}

static DYNAMIC_BASH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$\(|`|\$\{[^}]*\[@\]|\$\{[^}]*\[\*\]").unwrap()
});

/// Count entries in a bash array like source=(...) or sha256sums=(...)
/// Returns 0 for arrays with dynamic bash constructs (command substitution,
/// array expansion) since static token counting would be unreliable.
fn count_array_entries(content: &str, array_name: &str) -> usize {
    let pattern = format!(r"(?ms)^{array_name}\s*=\s*\((.*?)\)");
    let re = Regex::new(&pattern).unwrap();
    let Some(caps) = re.captures(content) else {
        return 0;
    };
    let body = &caps[1];
    if DYNAMIC_BASH_RE.is_match(body) {
        return 0;
    }
    count_bash_array_words(body)
}

/// Strip `#` comments from an array body.
///
/// Multi-line arrays are routinely annotated (`'abc…'  # voxtype-baseline`),
/// and counting those words inflated the entry count: `voxtype-bin` reported
/// "source has 10 entries but sha256sums has 145" because every comment and
/// blank line counted as an entry. A `#` only starts a comment at a word
/// boundary, so `a#b` inside a value is preserved.
fn strip_array_comments(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    for line in body.lines() {
        let mut quote: Option<char> = None;
        // `cut` indexes the char vector below, not the byte string: using
        // `line.len()` sliced by bytes and panicked on non-ASCII input.
        let bytes: Vec<char> = line.chars().collect();
        let mut cut = bytes.len();
        let mut i = 0;
        while i < bytes.len() {
            let c = bytes[i];
            match quote {
                Some(q) => {
                    if c == q {
                        quote = None;
                    }
                }
                None => {
                    if c == '\'' || c == '"' {
                        quote = Some(c);
                    } else if c == '#' {
                        let prev = if i == 0 { ' ' } else { bytes[i - 1] };
                        if prev.is_whitespace() || prev == '(' {
                            cut = i;
                            break;
                        }
                    }
                }
            }
            i += 1;
        }
        out.extend(bytes[..cut].iter());
        out.push('\n');
    }
    out
}

/// Count the words in a bash array body.
///
/// `TOKEN_RE` alone splits `"name"::"url"` (and `name::url`) into three
/// tokens, which made packages using the `source=("$file"::"$url")` form
/// report a bogus count mismatch. An `a::b` spec is a single entry, so
/// adjacent tokens joined by `::` are merged before counting.
fn count_bash_array_words(body: &str) -> usize {
    let body = strip_array_comments(body);
    // A quoted segment, a `::` joiner (its own token when between quotes), or
    // a bare word.
    let joiner = "::";
    let mut count = 0usize;
    // Set when the previous token ended a word that the next one continues.
    let mut continuing = false;

    for m in TOKEN_RE.find_iter(&body) {
        let token = m.as_str();

        if token == joiner {
            // `"a" :: "b"` - the entry continues, nothing counted yet.
            continuing = true;
            continue;
        }

        if token.ends_with(joiner) {
            // `a::b` already whole, or `a::"b"` where the url is separate.
            if !continuing {
                count += 1;
            }
            continuing = true;
            continue;
        }

        if !continuing {
            count += 1;
        }
        continuing = false;
    }

    count
}

#[cfg(test)]
mod tests {
    use super::*;

    fn analyze(name: &str, content: &str) -> Vec<String> {
        let ctx = PackageContext {
            name: name.into(),
            metadata: None,
            pkgbuild_content: Some(content.into()),
            install_script_content: None,
            prior_pkgbuild_content: None,
            git_log: vec![],
            maintainer_packages: vec![],
            github_stars: None,
            github_not_found: false,
            aur_comments: vec![],
            local_sources: vec![],
            committed_files: vec![],
            source_path: None,
            incomplete: vec![],
            update_baseline: None,
        };
        ChecksumAnalysis.analyze(&ctx).iter().map(|s| s.id.clone()).collect()
    }

    fn has(ids: &[String], id: &str) -> bool {
        ids.iter().any(|s| s == id)
    }

    #[test]
    fn no_checksums() {
        let ids = analyze("test-pkg", "pkgname=test\nsource=('https://example.com/a.tar.gz')\n");
        assert!(has(&ids, "P-NO-CHECKSUMS"));
    }

    #[test]
    fn skip_all() {
        let ids = analyze("test-pkg", "pkgname=test\nsource=('https://example.com/a.tar.gz')\nsha256sums=('SKIP')\n");
        assert!(has(&ids, "P-SKIP-ALL"));
    }

    #[test]
    fn weak_checksums() {
        let ids = analyze("test-pkg", "pkgname=test\nsource=('https://example.com/a.tar.gz')\nsha1sums=('da39a3ee5e6b4b0d3255bfef95601890afd80709')\n");
        assert!(has(&ids, "P-WEAK-CHECKSUMS"));
    }

    #[test]
    fn checksum_mismatch() {
        let ids = analyze("test-pkg", "pkgname=test\nsource=('a.tar.gz' 'b.tar.gz')\nsha256sums=('abc123')\n");
        assert!(has(&ids, "P-CHECKSUM-MISMATCH"));
    }

    #[test]
    fn vcs_skip_not_flagged() {
        let ids = analyze("tool-git", "pkgname=tool-git\nsource=('git+https://github.com/user/tool.git')\nsha256sums=('SKIP')\n");
        assert!(!has(&ids, "P-SKIP-ALL"), "VCS package should not flag SKIP checksums");
        assert!(!has(&ids, "P-NO-CHECKSUMS"), "VCS package should not flag missing checksums");
    }

    #[test]
    fn strong_checksum_no_weak_flag() {
        let ids = analyze("test-pkg", "pkgname=test\nsource=('a.tar.gz')\nsha256sums=('abc123')\n");
        assert!(!has(&ids, "P-WEAK-CHECKSUMS"));
    }

    // --- Arch-specific array false positive regression ---

    #[test]
    fn checksum_mismatch_points_and_wording() {
        let ctx = PackageContext {
            name: "test-pkg".into(),
            metadata: None,
            pkgbuild_content: Some("source=('a.tar.gz' 'b.tar.gz')\nsha256sums=('abc123')\n".into()),
            install_script_content: None,
            prior_pkgbuild_content: None,
            git_log: vec![],
            maintainer_packages: vec![],
            github_stars: None,
            github_not_found: false,
            aur_comments: vec![],
            local_sources: vec![],
            committed_files: vec![],
            source_path: None,
            incomplete: vec![],
            update_baseline: None,
        };
        let signals = ChecksumAnalysis.analyze(&ctx);
        let mismatch = signals.iter().find(|s| s.id == "P-CHECKSUM-MISMATCH").unwrap();
        assert_eq!(mismatch.points, 25);
        assert!(mismatch.description.contains("checksum count mismatch"));
    }

    #[test]
    fn checksum_arch_specific_no_mismatch() {
        let ids = analyze("test-pkg", "source=('a.tar.gz' 'b.patch')\nsource_x86_64=('c.tar.gz')\nsha256sums=('hash1' 'hash2')\nsha256sums_x86_64=('hash3')\n");
        assert!(!has(&ids, "P-CHECKSUM-MISMATCH"), "Arch-specific arrays should not cause mismatch, got: {ids:?}");
    }

    #[test]
    fn checksum_arch_specific_real_mismatch() {
        let ids = analyze("test-pkg", "source=('a.tar.gz' 'b.patch')\nsha256sums=('hash1')\n");
        assert!(has(&ids, "P-CHECKSUM-MISMATCH"));
    }

    #[test]
    fn arch_only_checksums_no_false_no_checksums() {
        // Package with only arch-specific checksum arrays should NOT fire P-NO-CHECKSUMS
        let ids = analyze("test-bin", "source_x86_64=('a.tar.gz')\nsha256sums_x86_64=('hash1')\n");
        assert!(!has(&ids, "P-NO-CHECKSUMS"), "arch-specific checksums should count, got: {ids:?}");
    }

    #[test]
    fn dynamic_source_array_no_mismatch() {
        // source uses bash array expansion — static counting is unreliable, skip mismatch
        let ids = analyze("test-pkg", "source=(\"$_iso\"\n  \"${_fonts[@]/#/file://}\"\n  file://license.rtf)\nsha256sums=('hash1' 'hash2' 'hash3')\n");
        assert!(!has(&ids, "P-CHECKSUM-MISMATCH"), "dynamic source array should not trigger mismatch, got: {ids:?}");
    }

    #[test]
    fn dynamic_checksum_array_no_mismatch() {
        // sha256sums uses command substitution — static counting is unreliable, skip mismatch
        let ids = analyze("test-pkg", "source=('a.tar.gz' 'b.tar.gz')\nsha256sums=($(awk \"BEGIN{for(c=0;c<2;c++) printf \\\"SKIP\\n\\\"}\"))\n");
        assert!(!has(&ids, "P-CHECKSUM-MISMATCH"), "dynamic checksum array should not trigger mismatch, got: {ids:?}");
    }

    #[test]
    fn mismatch_emits_only_one_signal() {
        // Multiple arch suffixes with mismatches should only emit one P-CHECKSUM-MISMATCH
        let ctx = PackageContext {
            name: "test-bin".into(),
            metadata: None,
            pkgbuild_content: Some("source_x86_64=('a' 'b' 'c')\nsha256sums_x86_64=('h1')\nsource_aarch64=('d' 'e' 'f')\nsha256sums_aarch64=('h2')\n".into()),
            install_script_content: None,
            prior_pkgbuild_content: None,
            git_log: vec![],
            maintainer_packages: vec![],
            github_stars: None,
            github_not_found: false,
            aur_comments: vec![],
            local_sources: vec![],
            committed_files: vec![],
            source_path: None,
            incomplete: vec![],
            update_baseline: None,
        };
        let signals = ChecksumAnalysis.analyze(&ctx);
        let mismatch_count = signals.iter().filter(|s| s.id == "P-CHECKSUM-MISMATCH").count();
        assert_eq!(mismatch_count, 1, "should emit exactly one mismatch signal, got {mismatch_count}");
    }
}

#[cfg(test)]
mod word_count_tests {
    use super::*;

    #[test]
    fn counts_plain_quoted_entries() {
        assert_eq!(count_bash_array_words("'a.tar.gz' 'b.patch' 'SKIP'"), 3);
        assert_eq!(count_bash_array_words("\"a\" \"b\""), 2);
    }

    #[test]
    fn counts_unquoted_entries() {
        assert_eq!(count_bash_array_words("a.tar.gz b.patch"), 2);
    }

    #[test]
    fn name_url_spec_is_one_entry() {
        // flutter-bin: source=("$_pkgsrc.$_pkgext"::"$_url_dl/...")
        assert_eq!(count_bash_array_words(r#""file.tar.xz"::"https://x/f.tar.xz""#), 1);
        assert_eq!(count_bash_array_words("file.tar.xz::https://x/f.tar.xz"), 1);
        assert_eq!(count_bash_array_words(r#"a::b 'c'::"d""#), 2);
    }

    #[test]
    fn flutter_bin_shape_no_mismatch() {
        let content = "pkgname=flutter-bin\nsource=(\"$_pkgsrc.$_pkgext\"::\"$_url_dl/flutter_linux_$pkgver-stable.$_pkgext\")\nmd5sums=('241d6028501954c409ec66afed158def')\n";
        let ctx = PackageContext {
            name: "flutter-bin".into(),
            metadata: None,
            pkgbuild_content: Some(content.into()),
            install_script_content: None,
            prior_pkgbuild_content: None,
            git_log: vec![],
            maintainer_packages: vec![],
            github_stars: None,
            github_not_found: false,
            aur_comments: vec![],
            local_sources: vec![],
            committed_files: vec![],
            source_path: None,
            incomplete: vec![],
            update_baseline: None,
        };
        let ids: Vec<String> = ChecksumAnalysis.analyze(&ctx).iter().map(|s| s.id.clone()).collect();
        assert!(
            !ids.iter().any(|s| s == "P-CHECKSUM-MISMATCH"),
            "name::url source must count as one entry, got: {ids:?}"
        );
    }
}

