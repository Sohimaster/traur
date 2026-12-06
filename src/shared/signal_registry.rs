use crate::shared::patterns::PatternDatabase;
use crate::shared::scoring::SignalCategory;

/// A signal definition (metadata only, no compiled regex).
pub struct SignalDef {
    pub id: String,
    pub category: SignalCategory,
    #[allow(dead_code)]
    pub points: u32,
    pub description: String,
    #[allow(dead_code)]
    pub is_override_gate: bool,
}

/// Return all known signal definitions (pattern-based + hardcoded).
pub fn all_signal_definitions() -> Vec<SignalDef> {
    let mut defs = pattern_signals();
    defs.extend(hardcoded_signals());
    defs.sort_by(|a, b| a.id.cmp(&b.id));
    defs
}

/// Load signal definitions from patterns.toml without compiling regexes.
fn pattern_signals() -> Vec<SignalDef> {
    let toml_str = include_str!("../../data/patterns.toml");
    let db: PatternDatabase = toml::from_str(toml_str).expect("Failed to parse patterns.toml");

    let mut defs = Vec::new();
    for (section, rules) in &db.sections {
        let category = match section.as_str() {
            "pkgbuild_analysis" | "install_script_analysis" | "source_url_analysis"
            | "gtfobins_analysis" => SignalCategory::Pkgbuild,
            _ => SignalCategory::Pkgbuild, // safe default for any future sections
        };
        for rule in rules {
            defs.push(SignalDef {
                id: rule.id.clone(),
                category,
                points: rule.points,
                description: rule.description.clone(),
                is_override_gate: rule.override_gate,
            });
        }
    }
    defs
}

/// Hardcoded signals defined directly in feature code.
/// Keep in sync when adding/changing signals in feature analyze() methods.
fn hardcoded_signals() -> Vec<SignalDef> {
    use SignalCategory::*;
    let defs: Vec<(&str, SignalCategory, u32, &str, bool)> = vec![
        // metadata_analysis
        ("M-VOTES-ZERO", Metadata, 30, "Package has zero votes", false),
        ("M-VOTES-LOW", Metadata, 20, "Package has very few votes", false),
        ("M-POP-ZERO", Metadata, 25, "Popularity is 0 (no recent usage)", false),
        ("M-NO-MAINTAINER", Metadata, 20, "Package is orphaned (no maintainer)", false),
        ("M-NO-URL", Metadata, 15, "No upstream URL provided", false),
        ("M-NO-LICENSE", Metadata, 10, "No license specified", false),
        ("M-OUT-OF-DATE", Metadata, 5, "Package is flagged as out of date", false),
        // name_analysis
        ("B-NAME-IMPERSONATE", Behavioral, 65, "Name looks like impersonation of a popular package", false),
        ("B-TYPOSQUAT", Behavioral, 55, "Name is suspiciously similar to a popular package", false),
        // maintainer_analysis
        ("B-MAINTAINER-NEW", Behavioral, 30, "Maintainer has only 1 package, created recently", false),
        ("B-MAINTAINER-SINGLE", Behavioral, 15, "Maintainer has only 1 package", false),
        ("B-MAINTAINER-BATCH", Behavioral, 45, "Maintainer created 3+ packages in the last 48 hours", false),
        // orphan_takeover_analysis
        ("B-SUBMITTER-CHANGED", Behavioral, 15, "Package maintainer differs from original submitter", false),
        ("B-ORPHAN-TAKEOVER", Behavioral, 50, "Adopted package with new git author (orphan takeover pattern)", false),
        // bin_source_verification
        ("B-BIN-GITHUB-ORG-MISMATCH", Behavioral, 50, "-bin package source downloads from different GitHub org than upstream", false),
        ("B-BIN-DOMAIN-MISMATCH", Behavioral, 30, "-bin package source downloads from different domain than upstream", false),
        ("B-BIN-FOREIGN-CODE-EXEC", Behavioral, 95, "-bin package runs code from a git source owned by a different GitHub org than upstream (CHAOS RAT shape)", true),
        // git_history_analysis
        ("T-SINGLE-COMMIT", Temporal, 20, "Git history has only 1 commit", false),
        ("T-NEW-PACKAGE", Temporal, 25, "Package is very new (< 7 days old)", false),
        ("T-MALICIOUS-DIFF", Temporal, 55, "Latest commit introduces network code not present in prior history", false),
        ("T-AUTHOR-CHANGE", Temporal, 25, "Git history shows multiple different authors", false),
        // aur_comments_analysis
        ("M-COMMENTS-SECURITY", Metadata, 40, "Recent AUR comments contain security-related warnings", false),
        // github_stars
        ("M-GITHUB-STARS-ZERO", Metadata, 20, "Upstream GitHub repo has 0 stars", false),
        ("M-GITHUB-STARS-LOW", Metadata, 10, "Upstream GitHub repo has very few stars (<10)", false),
        ("M-GITHUB-NOT-FOUND", Metadata, 25, "Upstream URL points to GitHub but repo does not exist", false),
        // pkgbuild_diff_analysis
        ("T-DIFF-NEW-SUSPICIOUS", Temporal, 40, "Newly introduced suspicious pattern not in prior version", false),
        ("T-DIFF-NEW-DEP-NPM-BUN", Temporal, 50, "Newly added npm or bun dependency (often used for supply chain attacks)", false),
        ("T-DIFF-CHECKSUM-REMOVED", Temporal, 35, "Checksum array removed or all entries changed to SKIP", false),
        ("T-DIFF-SOURCE-DOMAIN-CHANGED", Temporal, 30, "Source URLs changed to a different domain", false),
        ("T-DIFF-MAJOR-REWRITE", Temporal, 15, ">50% of PKGBUILD lines changed (unusual for version bump)", false),
        // update_analysis
        ("T-UPDATE-OWNERSHIP-CHANGE", Temporal, 20, "New commit author or AUR maintainer since the installed version", false),
        ("T-UPDATE-NEW-ROOT-CODE", Temporal, 30, "Update adds unusual install commands, changes a pacman hook or a committed executable", false),
        ("T-TAKEOVER-RISKY-UPDATE", Temporal, 92, "Package changed hands and the update adds code that runs as root", true),
        ("T-TAKEOVER-UPDATE-CHANGE", Temporal, 60, "Package changed hands and the update changes how it is fetched or installed", false),
        // checksum_analysis
        ("P-NO-CHECKSUMS", Pkgbuild, 30, "No checksum array found in PKGBUILD", false),
        ("P-SKIP-ALL", Pkgbuild, 25, "All checksums are SKIP (no integrity verification)", false),
        ("P-WEAK-CHECKSUMS", Pkgbuild, 10, "Using weak checksums (md5/sha1) without stronger alternative", false),
        ("P-CHECKSUM-MISMATCH", Pkgbuild, 25, "Source count != checksum count", false),
        ("B-MALICIOUS-LIST", Behavioral, 100, "Package is on the public list of AUR packages compromised in the malware incident", true),
        // shell_analysis
        ("SA-VAR-CONCAT-EXEC", Pkgbuild, 85, "Variable concatenation resolves to download-and-execute", true),
        ("SA-QUOTE-SPLIT-EXEC", Pkgbuild, 85, "Quote splitting resolves to download-and-execute", true),
        ("SA-VAR-CONCAT-CMD", Pkgbuild, 55, "Variable concatenation resolves to dangerous command", false),
        ("SA-INDIRECT-EXEC", Pkgbuild, 70, "Variable with dangerous command in execution position", false),
        ("SA-CHARBYCHAR-CONSTRUCT", Pkgbuild, 75, "Printf/echo subshell char-by-char command construction", false),
        ("SA-DATA-BLOB-HEX", Pkgbuild, 50, "Embedded long hex string (possible encoded payload)", false),
        ("SA-DATA-BLOB-BASE64", Pkgbuild, 50, "Embedded long base64 string (possible encoded payload)", false),
        ("SA-HIGH-ENTROPY-HEREDOC", Pkgbuild, 55, "Heredoc with high entropy content", false),
        ("SA-BINARY-DOWNLOAD-NOCOMPILE", Pkgbuild, 60, "Downloads file and chmod +x with no compilation step", false),
        // eval_analysis
        ("P-EVAL-EXPANSION", Pkgbuild, 0, "eval of a variable expansion (fact, no risk)", false),
        ("SA-EVAL-SUBST-EXEC", Pkgbuild, 95, "eval of a command substitution that downloads or decodes code", true),
        ("SA-EVAL-SUBST", Pkgbuild, 35, "eval of a command substitution with an unrecognised source", false),
        ("SA-EVAL-DYNAMIC", Pkgbuild, 15, "eval of a dynamically built argument", false),
        // install_script_analysis
        ("P-INSTALL-UNRESOLVED", Pkgbuild, 50, "install= names a file that was not found; its contents were not analysed", false),
        // pipe_chain_analysis
        ("SA-PIPE-DOWNLOAD-EXEC", Pkgbuild, 95, "Downloaded content piped into an interpreter that executes it", true),
        ("SA-PIPE-DECODE-EXEC", Pkgbuild, 90, "Decoded content piped into an interpreter that executes it", true),
        ("SA-EXFIL-PIPE", Behavioral, 95, "Credential directory read and sent over the network in one pipeline", true),
        // command_analysis (tree-sitter command view; IS-/LS- prefixes for install scripts and local sources)
        ("SA-OBFUSCATED-COMMAND", Pkgbuild, 95, "Command name hidden with a shell trick (quote split, $'\\x..', $IFS, escaped letters)", true),
        ("SA-SUBST-DOWNLOAD-EXEC", Pkgbuild, 95, "Download executed through <(...) or $(...)", true),
        ("SA-SUBST-DECODE-EXEC", Pkgbuild, 90, "Decoded content executed through $(...)", true),
        ("SA-INLINE-FETCH-EXEC", Pkgbuild, 95, "Inline interpreter program that downloads or decodes code and executes it", true),
        ("SA-DOWNLOAD-THEN-EXEC", Pkgbuild, 95, "File fetched outside source=() (download or git clone) and then executed", true),
        ("SA-CREDENTIAL-READ", Pkgbuild, 92, "Command touches the user's secret stores (SSH, GPG, cloud, browser, wallet)", true),
        ("SA-PRIV-ESC-IN-BUILD", Pkgbuild, 90, "sudo/doas/pkexec/run0/su running the package's own code during makepkg", true),
        ("SA-SUDO-IN-BUILD", Pkgbuild, 90, "sudo/doas of a system command during makepkg (DANGEROUS: risky packaging, not an attack shape)", true),
        ("SA-GLOBAL-PKG-INSTALL", Pkgbuild, 90, "Package manager installs into the system or home during the build", true),
        ("SA-MINER-RUN", Pkgbuild, 95, "Coin miner started with pool arguments", true),
        ("P-PKG-MANAGER-AT-INSTALL", Pkgbuild, 95, "npm/bun/pip/gem install at install time (Atomic Arch shape)", true),
        ("P-INSTALL-TOPLEVEL-CODE", Pkgbuild, 90, "Install script runs code outside every pre_/post_ function", true),
        ("P-INSTALL-BACKDOOR", Pkgbuild, 95, "Install script grants access or wipes traces (sudoers, users, sshd, tunnels, ld.so.preload, user homes)", true),
        ("P-INSTALL-ACCESS-CHANGE", Pkgbuild, 30, "Install script makes one access or persistence change", false),
        ("P-INSTALL-UNLISTED-COMMAND", Pkgbuild, 40, "Install script runs commands outside the usual install-script vocabulary", false),
        // committed_file_analysis
        ("P-COMMITTED-EXECUTABLE", Pkgbuild, 90, "Native executable committed to the package repository", true),
        ("P-DUPLICATE-SOURCE-ARRAY", Pkgbuild, 30, "source=() assigned more than once at the top level", false),
        ("P-INSTALL-HIDDEN-FILE", Pkgbuild, 60, "Install script is a hidden dot-file", false),
    ];

    defs.into_iter()
        .map(|(id, cat, pts, desc, gate)| SignalDef {
            id: id.to_string(),
            category: cat,
            points: pts,
            description: desc.to_string(),
            is_override_gate: gate,
        })
        .collect()
}

/// Ids defined by regex patterns in `patterns.toml`.
pub fn pattern_ids() -> &'static std::collections::HashSet<String> {
    static IDS: std::sync::LazyLock<std::collections::HashSet<String>> =
        std::sync::LazyLock::new(|| pattern_signals().into_iter().map(|d| d.id).collect());
    &IDS
}

/// Check if a signal ID is known (either exact match or IS-prefixed variant).
pub fn is_known_signal(id: &str) -> bool {
    let base = id
        .strip_prefix("IS-")
        .or_else(|| id.strip_prefix("LS-"))
        .unwrap_or(id);
    all_signal_definitions().iter().any(|d| d.id == base)
}

/// Parse a category name string into a SignalCategory.
pub fn category_from_str(s: &str) -> Option<SignalCategory> {
    match s.to_lowercase().as_str() {
        "metadata" => Some(SignalCategory::Metadata),
        "pkgbuild" => Some(SignalCategory::Pkgbuild),
        "behavioral" => Some(SignalCategory::Behavioral),
        "temporal" => Some(SignalCategory::Temporal),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn has_pattern_and_hardcoded_signals() {
        let defs = all_signal_definitions();
        // Should have pattern-based signals from patterns.toml
        assert!(defs.iter().any(|d| d.id == "P-CURL-PIPE"));
        // Should have hardcoded signals
        assert!(defs.iter().any(|d| d.id == "M-VOTES-ZERO"));
        assert!(defs.iter().any(|d| d.id == "SA-VAR-CONCAT-EXEC"));
        // Reasonable total count (254 patterns + hardcoded)
        assert!(defs.len() > 250, "Expected 250+ signals, got {}", defs.len());
    }

    #[test]
    fn known_signal_check() {
        assert!(is_known_signal("P-CURL-PIPE"));
        assert!(is_known_signal("IS-SA-VAR-CONCAT-EXEC"));
        assert!(!is_known_signal("NONEXISTENT"));
    }
}
