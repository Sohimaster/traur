# Features

Each subdirectory is a self-contained analysis feature implementing the `Feature` trait from `mod.rs`.

## Feature trait

```rust
pub trait Feature {
    fn analyze(&self, ctx: &PackageContext) -> Vec<Signal>;
}
```

Features receive a `PackageContext` (all collected data about a package) and return signals they detected. The coordinator runs all features and feeds signals to the scoring engine.

Each signal should populate `matched_line: Option<String>` with the exact triggering line (trimmed) when applicable. For PKGBUILD/pattern-based features, find the matching line after regex match. For metadata/behavioral features, use `None`.

## Registered features

| Feature | What it detects | Signal category | Weight |
|---------|----------------|-----------------|--------|
| `pkgbuild_analysis` | Dangerous shell patterns in PKGBUILD | Pkgbuild | 0.45 |
| `install_script_analysis` | Suspicious code in .install files | Pkgbuild | 0.45 |
| `source_url_analysis` | Suspicious source URLs | Pkgbuild | 0.45 |
| `checksum_analysis` | Missing/weak/mismatched checksums | Pkgbuild | 0.45 |
| `metadata_analysis` | AUR metadata red flags | Metadata | 0.15 |
| `name_analysis` | Typosquatting and impersonation | Behavioral | 0.25 |
| `maintainer_analysis` | Maintainer reputation signals | Behavioral | 0.25 |
| `orphan_takeover_analysis` | Submitter != maintainer, orphan takeover pattern | Behavioral | 0.25 |
| `git_history_analysis` | Temporal signals from git history | Temporal | 0.15 |
| `shell_analysis` | Beyond-regex obfuscation in PKGBUILD + install scripts (var concat, indirect exec, char-by-char, data blobs, binary download) | Pkgbuild | 0.45 |
| `gtfobins_analysis` | GTFOBins-derived patterns in PKGBUILD + install scripts (reverse shells, pipe-to-interpreter, non-obvious exec) | Pkgbuild | 0.45 |
| `bin_source_verification` | -bin package source domain vs upstream URL mismatch | Behavioral | 0.25 |
| `pkgbuild_diff_analysis` | PKGBUILD diff: new suspicious patterns, new npm/bun dependencies, removed checksums, domain changes, rewrites | Temporal | 0.15 |
| `github_stars` | GitHub upstream star count (zero, low, repo not found) | Metadata | 0.15 |
| `aur_comments_analysis` | AUR comments scanning for security keywords | Metadata | 0.15 |
| `pipe_chain_analysis` | Download/decode piped into something that executes it; HEAD/to-file downloads and inline programs (`awk '{print}'`, `python -c`) read stdin as data | Pkgbuild | 0.45 |
| `command_analysis` | tree-sitter command view: obfuscated command names, substitution/inline/download-then-run execution, sudo in build, install-time package managers, install backdoors, unusual install commands | Pkgbuild | 0.45 |
| `committed_file_analysis` | Committed native executables, duplicate `source=()`, hidden install scripts | Pkgbuild | 0.45 |
| `update_analysis` | Changes since the installed version judged with who made them: new hands + new root-time code gates | Temporal | 0.15 |

## Adding a new feature

1. Create a new directory under `src/features/`
2. Add `mod.rs` implementing the `Feature` trait
3. Add `CLAUDE.md` explaining what the feature detects
4. Register the feature in `all_features()` in this module's `mod.rs`
5. If using regex patterns, add them to `data/patterns.toml` under a section matching your feature name
