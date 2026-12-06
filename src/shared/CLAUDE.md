# Shared Components

Reusable modules consumed by features and the coordinator. Code goes here if it's used by 2+ features or by the coordinator.

## Modules

| Module | Purpose | Used by |
|--------|---------|---------|
| `models.rs` | `PackageContext` (with `github_stars`, `github_not_found`, `aur_comments`), `AurPackage`, `GitCommit` | All features |
| `aur_rpc.rs` | AUR RPC v5 API client (reqwest, blocking) | coordinator, metadata, maintainer, name features |
| `aur_git.rs` | Git clone/fetch+reset/diff/log. A failed refresh is an error, never a stale scan | coordinator, pkgbuild, install_script, git_history features |
| `scoring.rs` | `Signal`, `SignalCategory`, `Tier`, `ScanResult`, `compute_score()` | coordinator |
| `patterns.rs` | Load TOML pattern rules, compile to regex | pkgbuild, install_script, source_url, gtfobins features |
| `cache.rs` | Cache directory management (XDG_CACHE_HOME) | aur_git, aur_rpc |
| `config.rs` | User config from ~/.config/traur/config.toml | coordinator |
| `output.rs` | Colored text + JSON formatters for ScanResult | coordinator (via main.rs) |
| `bulk.rs` | Batch metadata fetch, maintainer prefetch, clone-with-retry | bench, cmd_scan_all_installed |
| `github.rs` | GitHub API client (star count, repo existence). Supports `GITHUB_TOKEN` env var for higher rate limits | coordinator, github_stars feature |
| `aur_comments.rs` | AUR package page HTML scraper for comment extraction | coordinator, aur_comments_analysis feature |
| `signal_registry.rs` | Central registry of all signal definitions (pattern + hardcoded) | cmd_signals, cmd_ignore |
| `shell_commands.rs` | tree-sitter-bash command view: decoded names (`b''u''n` -> `bun`), `NameForm`, args, function, redirects, substitutions; parses `sh -c` strings and heredocs written to executables. `resolve_constants()` expands single-assignment plain-word constants and one-command wrapper functions (only around downloaders, package managers, shells, privilege tools) before analysis | command_analysis, pipe_chain_analysis, bin_source_verification, coordinator |
| `update_baseline.rs` | Installed version from pacman's local db, the matching commit, and what changed since (new authors, install commands, hooks, executables); hardened `git()`; per-package maintainer memory | coordinator (`read_history`), update_analysis |
| `local_scan.rs` | Reads a package directory: install script resolution (`$pkgname`, `${pkgname%-git}`, split packages), local sources, committed files. Also used for clones via `coordinator::read_repo_files` | coordinator, corpus tests |

## When to put code here vs in a feature

- **Here**: Generic utilities, API clients, data types, scoring logic
- **Feature**: Analysis logic specific to one concern (even if it calls shared code)
