mod bench;
mod coordinator;
mod features;
mod prebuild;
mod shared;

use clap::{Parser, Subcommand};
use std::process;

#[derive(Parser)]
#[command(name = "traur", version, about = "Trust scoring for AUR packages")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a package (or all installed AUR packages if none specified)
    Scan {
        /// Package name to scan (or --pkgbuild for local)
        package: Option<String>,

        /// Scan a local PKGBUILD file (the whole directory is analysed)
        #[arg(long)]
        pkgbuild: Option<String>,

        /// Scan a local package directory: PKGBUILD, .install and committed sources
        #[arg(long)]
        dir: Option<String>,

        /// Scan all installed AUR packages (default when no package given)
        #[arg(long)]
        all_installed: bool,

        /// Number of concurrent scan threads (for bulk scanning)
        #[arg(long, default_value_t = 4)]
        jobs: usize,

        /// Output as JSON
        #[arg(long)]
        json: bool,

        /// Show the exact line that triggered each signal
        #[arg(short = 'v', long)]
        verbose: bool,

        /// Only show flagged packages (SKETCHY and above)
        #[arg(short = 'f', long)]
        flagged_only: bool,

        /// Send a desktop notification when packages are flagged
        /// (for unattended runs from a systemd timer or cron)
        #[arg(long)]
        notify: bool,
    },
    /// Whitelist a package (skip future scans)
    Allow {
        /// Package name to whitelist
        package: String,
    },
    /// Benchmark scanning the N most recently modified AUR packages
    Bench {
        /// Number of packages to scan
        #[arg(long, default_value_t = 1000)]
        count: usize,

        /// Number of concurrent scan threads
        #[arg(long, default_value_t = 8)]
        jobs: usize,
    },
    /// List all available signals
    Signals {
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Ignore a signal or category (exclude from scoring and output)
    Ignore {
        /// Signal ID to ignore (e.g. P-PYTHON-INLINE)
        signal_id: Option<String>,

        /// Ignore all signals in a category (Metadata, Pkgbuild, Behavioral, Temporal)
        #[arg(long)]
        category: Option<String>,
    },
    /// Unignore a previously ignored signal or category
    Unignore {
        /// Signal ID to restore
        signal_id: Option<String>,

        /// Restore all signals in a category
        #[arg(long)]
        category: Option<String>,
    },
    /// Remove cached git clones (all packages, or a specific one)
    Clean {
        /// Package name to remove from cache (omit to clear entire cache)
        package: Option<String>,
    },
    /// Scan a package directory before it is built; exit 1 to stop the build.
    /// Used as paru's PreBuildCommand and by the makepkg wrapper.
    Prebuild {
        /// Package directory (default: the current directory)
        dir: Option<String>,
    },
    /// Configure paru to scan every AUR package before building it
    Setup {
        /// Write the change without asking
        #[arg(long, short)]
        yes: bool,
    },
}

fn main() {
    let cli = Cli::parse();

    let exit_code = match cli.command {
        Commands::Scan {
            package,
            pkgbuild,
            dir,
            all_installed,
            jobs,
            json,
            verbose,
            flagged_only,
            notify,
        } => cmd_scan(
            package,
            pkgbuild,
            dir,
            all_installed,
            jobs,
            json,
            verbose,
            flagged_only,
            notify,
        ),
        Commands::Allow { package } => cmd_allow(&package),
        Commands::Bench { count, jobs } => bench::run(count, jobs),
        Commands::Signals { json } => cmd_signals(json),
        Commands::Ignore { signal_id, category } => cmd_ignore(signal_id.as_deref(), category.as_deref()),
        Commands::Unignore { signal_id, category } => cmd_unignore(signal_id.as_deref(), category.as_deref()),
        Commands::Clean { package } => cmd_clean(package.as_deref()),
        Commands::Prebuild { dir } => prebuild::run(dir),
        Commands::Setup { yes } => prebuild::setup(yes),
    };

    process::exit(exit_code);
}

fn cmd_scan(
    package: Option<String>,
    pkgbuild: Option<String>,
    dir: Option<String>,
    _all_installed: bool,
    jobs: usize,
    json: bool,
    verbose: bool,
    flagged_only: bool,
    notify: bool,
) -> i32 {
    // `--dir` is the full-fidelity local scan: PKGBUILD, the `.install`
    // pacman will run, and committed `source=()` files. It is what the
    // `makepkg` wrapper uses, because a `.install` payload is invisible to a
    // PKGBUILD-only scan.
    if let Some(target) = dir.or_else(|| pkgbuild.clone()) {
        let path = std::path::Path::new(&target);
        let (root, name) = if path.is_dir() {
            (
                path.to_path_buf(),
                path.file_name().and_then(|n| n.to_str()).unwrap_or("local").to_string(),
            )
        } else {
            (
                shared::local_scan::package_dir_for(path),
                path.parent()
                    .and_then(|p| p.file_name())
                    .and_then(|n| n.to_str())
                    .unwrap_or("local")
                    .to_string(),
            )
        };
        let mut loaded = match shared::local_scan::load_dir(&name, &root) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("Error reading {target}: {e}");
                return 1;
            }
        };
        coordinator::enrich_from_git(&mut loaded.context, &root);
        let result = coordinator::run_analysis(&loaded.context);

        // Anything not analysed is reported, so nobody reads a partial scan as
        // a clean one.
        if !json {
            if loaded.capped {
                eprintln!(
                    "  note: local source limit reached; some files were not analysed"
                );
            }
            for (name, reason) in &loaded.skipped_sources {
                eprintln!("  note: {name} not analysed: {reason}");
            }
        }

        if json {
            shared::output::print_json(&result);
        } else {
            shared::output::print_text(&result, verbose);
        }
        return if result.tier >= shared::scoring::Tier::Suspicious
            || result.tier == shared::scoring::Tier::Unknown
        {
            1
        } else {
            0
        };
    }

    if let Some(pkg) = package {
        return cmd_scan_single(&pkg, json, verbose);
    }

    // No package, no pkgbuild -> scan all installed AUR packages
    cmd_scan_all_installed(jobs, json, verbose, flagged_only, notify)
}

fn cmd_scan_single(pkg: &str, json: bool, verbose: bool) -> i32 {
    match coordinator::scan_package(pkg, json, verbose) {
        Ok(tier) => {
            use shared::scoring::Tier;
            match tier {
                Tier::Trusted | Tier::Ok | Tier::Sketchy => 0,
                Tier::Suspicious | Tier::Dangerous | Tier::Malicious => 1,
                // Inconclusive is an error, not a verdict: a script must not
                // read it as "clean" (PLAN.md N4.4).
                Tier::Unknown => 1,
            }
        }
        Err(e) => {
            eprintln!("Error scanning {pkg}: {e}");
            1
        }
    }
}

fn cmd_scan_all_installed(
    jobs: usize,
    json: bool,
    verbose: bool,
    flagged_only: bool,
    notify: bool,
) -> i32 {
    use crate::shared::bulk::{batch_fetch_metadata_with_errors, clone_with_retry, prefetch_maintainer_packages};
    use crate::shared::scoring::{ScanResult, Tier};
    use colored::Colorize;
    use indicatif::{ProgressBar, ProgressStyle};
    use rayon::prelude::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    let mut names = match get_installed_aur_packages() {
        Ok(names) if names.is_empty() => {
            eprintln!("No AUR packages installed.");
            return 0;
        }
        Ok(names) => names,
        Err(e) => {
            eprintln!("Error: {e}");
            return 1;
        }
    };

    eprintln!("  Fetching package metadata for {} installed packages...", names.len());
    let (metadata, failures) = batch_fetch_metadata_with_errors(&names);
    if failures > 0 || metadata.is_empty() {
        eprintln!("Scan inconclusive: AUR metadata unavailable or no installed packages found on AUR.");
        if json { println!("[]"); }
        return 1;
    }
    let not_found: Vec<&str> = names
        .iter()
        .filter(|n| !metadata.contains_key(n.as_str()))
        .map(|n| n.as_str())
        .collect();
    if !not_found.is_empty() {
        eprintln!("  Skipping {} not on AUR: {}", not_found.len(), not_found.join(", "));
        names.retain(|n| metadata.contains_key(n.as_str()));
    }
    let total = names.len();
    eprintln!(
        "{}",
        format!("Scanning {} AUR packages...", total).bold()
    );

    let maintainer_packages = prefetch_maintainer_packages(&metadata);

    let config = shared::config::load_config();

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(jobs)
        .build()
        .expect("Failed to build thread pool");

    let pb = ProgressBar::new(total as u64);
    pb.set_style(
        ProgressStyle::default_bar()
            .template("[{elapsed_precise}] {bar:40.cyan/blue} {pos}/{len} ({per_sec})")
            .unwrap()
            .progress_chars("##-"),
    );

    let tier_counts: [AtomicU64; 7] = std::array::from_fn(|_| AtomicU64::new(0));
    let error_count = AtomicU64::new(0);
    let flagged = std::sync::Mutex::new(Vec::<ScanResult>::new());

    pool.install(|| {
        names.par_iter().for_each(|name| {
            let result = if let Some(meta) = metadata.get(name).cloned() {
                let maint_pkgs = meta
                    .maintainer
                    .as_deref()
                    .and_then(|m| maintainer_packages.get(m))
                    .cloned()
                    .unwrap_or_default();

                match clone_with_retry(name, meta, maint_pkgs) {
                    Ok(ctx) => Ok(coordinator::run_analysis_with_config(&ctx, &config)),
                    Err(e) => Err(e),
                }
            } else {
                Err("not found on AUR".to_string())
            };

            match result {
                Ok(scan) => {
                    let idx = match scan.tier {
                        Tier::Trusted => 0,
                        Tier::Ok => 1,
                        Tier::Sketchy => 2,
                        Tier::Suspicious => 3,
                        Tier::Malicious => 4,
                        Tier::Unknown => 5,
                        Tier::Dangerous => 6,
                    };
                    tier_counts[idx].fetch_add(1, Ordering::Relaxed);

                    if !flagged_only || scan.tier >= Tier::Sketchy {
                        flagged.lock().unwrap().push(scan);
                    }
                }
                Err(e) => {
                    eprintln!("  error: {name}: {e}");
                    error_count.fetch_add(1, Ordering::Relaxed);
                }
            }

            pb.inc(1);
        });
    });

    pb.finish_and_clear();

    let mut flagged = flagged.into_inner().unwrap();
    let errors = error_count.load(Ordering::Relaxed) as usize;
    let scanned = total - errors;

    if json {
        flagged.sort_by(|a, b| a.score.cmp(&b.score));
        let json_str = serde_json::to_string_pretty(&flagged).expect("Failed to serialize");
        println!("{json_str}");
    } else {
        println!();
        println!("{}", "=== traur scan results ===".bold());
        println!("  Scanned: {} packages ({} errors)", scanned, errors);
        println!(
            "  TRUSTED: {}  OK: {}  SKETCHY: {}  SUSPICIOUS: {}  DANGEROUS: {}  MALICIOUS: {}  INCONCLUSIVE: {}",
            tier_counts[0].load(Ordering::Relaxed),
            tier_counts[1].load(Ordering::Relaxed),
            tier_counts[2].load(Ordering::Relaxed),
            tier_counts[3].load(Ordering::Relaxed),
            tier_counts[6].load(Ordering::Relaxed),
            tier_counts[4].load(Ordering::Relaxed),
            tier_counts[5].load(Ordering::Relaxed),
        );

        if !flagged.is_empty() {
            flagged.sort_by(|a, b| a.score.cmp(&b.score));
            println!();
            println!(
                "{}",
                format!(
                    "=== {} {} ===",
                    flagged.len(),
                    if flagged_only { "flagged packages (SKETCHY+)" } else { "packages" }
                )
                .bold()
            );
            for result in &flagged {
                println!();
                shared::output::print_text(result, verbose);
            }
        } else {
            println!();
            println!("{}", "All packages look clean.".green());
        }
    }

    let suspicious = tier_counts[3].load(Ordering::Relaxed);
    let malicious = tier_counts[4].load(Ordering::Relaxed);
    let dangerous = tier_counts[6].load(Ordering::Relaxed);
    let has_critical = suspicious > 0 || dangerous > 0 || malicious > 0;

    if notify {
        notify_flagged(suspicious, dangerous, malicious);
    }

    let inconclusive = tier_counts[5].load(Ordering::Relaxed);

    // An inconclusive scan is not "all clean": say so, so an unattended run
    // (timer, CI) does not read silence as a pass.
    if inconclusive > 0 && !json {
        println!();
        println!(
            "{}",
            format!(
                "  {inconclusive} package(s) could not be scanned (missing inputs; not a verdict)."
            )
            .cyan()
        );
    }

    if has_critical || inconclusive > 0 { 1 } else { 0 }
}

/// Show a desktop notification when a scan finds critical packages.
///
/// This is what makes unattended scanning useful: run
/// `traur scan --flagged-only --notify` from a systemd timer and only hear
/// about it when something needs attention. Failure to notify is not an error.
fn notify_flagged(suspicious: u64, dangerous: u64, malicious: u64) {
    use std::process::Command;

    if suspicious == 0 && dangerous == 0 && malicious == 0 {
        return;
    }

    let mut parts = Vec::new();
    if malicious > 0 {
        parts.push(format!("{malicious} MALICIOUS"));
    }
    if dangerous > 0 {
        parts.push(format!("{dangerous} DANGEROUS"));
    }
    if suspicious > 0 {
        parts.push(format!("{suspicious} SUSPICIOUS"));
    }
    let body = format!(
        "{} AUR package(s) flagged. Run 'traur scan --flagged-only' for details.",
        parts.join(", ")
    );

    let _ = Command::new("notify-send")
        .args([
            "--urgency=critical",
            "--app-name=traur",
            "traur: AUR packages need review",
            &body,
        ])
        .status();
}

/// Get list of installed AUR (foreign) package names via `pacman -Qm`.
fn get_installed_aur_packages() -> Result<Vec<String>, String> {
    use std::process::Command;

    let output = Command::new("pacman")
        .args(["-Qm"])
        .output()
        .map_err(|e| format!("Failed to run pacman: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("pacman -Qm failed: {stderr}"));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let names: Vec<String> = stdout
        .lines()
        .filter_map(|line| {
            let name = line.split_whitespace().next()?;
            if name.is_empty() {
                None
            } else {
                Some(name.to_string())
            }
        })
        .collect();

    Ok(names)
}

fn cmd_allow(package: &str) -> i32 {
    match shared::config::add_to_whitelist(package) {
        Ok(()) => {
            eprintln!("Whitelisted: {package}");
            eprintln!("  Saved to {}", shared::config::config_path().display());
            0
        }
        Err(e) => {
            eprintln!("Error: {e}");
            1
        }
    }
}

fn cmd_signals(json: bool) -> i32 {
    use shared::scoring::SignalCategory;
    use shared::signal_registry::all_signal_definitions;

    let defs = all_signal_definitions();
    let config = shared::config::load_config();
    let ignored_signals = &config.ignored.signals;
    let ignored_categories = &config.ignored.categories;

    let is_ignored = |d: &shared::signal_registry::SignalDef| -> bool {
        if ignored_signals.contains(&d.id) {
            return true;
        }
        let cat_str = format!("{:?}", d.category);
        ignored_categories.iter().any(|c| c.eq_ignore_ascii_case(&cat_str))
    };

    if json {
        let entries: Vec<serde_json::Value> = defs
            .iter()
            .map(|d| {
                serde_json::json!({
                    "id": d.id,
                    "category": format!("{:?}", d.category),
                    "description": d.description,
                    "ignored": is_ignored(d),
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&entries).expect("Failed to serialize")
        );
        return 0;
    }

    let categories = [
        (SignalCategory::Metadata, "Metadata (weight 0.15)"),
        (SignalCategory::Pkgbuild, "Pkgbuild (weight 0.45)"),
        (SignalCategory::Behavioral, "Behavioral (weight 0.25)"),
        (SignalCategory::Temporal, "Temporal (weight 0.15)"),
    ];

    let mut total = 0;
    let mut ignored_count = 0;

    for (cat, label) in &categories {
        let cat_defs: Vec<_> = defs.iter().filter(|d| d.category == *cat).collect();
        if cat_defs.is_empty() {
            continue;
        }
        println!("\n  {label}");
        for d in &cat_defs {
            let sig_ignored = is_ignored(d);
            let marker = if sig_ignored { " [IGNORED]" } else { "" };
            println!(
                "  {:<36} {}{}",
                d.id, d.description, marker
            );
            total += 1;
            if sig_ignored {
                ignored_count += 1;
            }
        }
    }

    println!();
    if ignored_count > 0 {
        println!("  {total} signals ({ignored_count} ignored)");
    } else {
        println!("  {total} signals");
    }
    0
}

fn cmd_ignore(signal_id: Option<&str>, category: Option<&str>) -> i32 {
    match (signal_id, category) {
        (Some(id), None) => {
            if !shared::signal_registry::is_known_signal(id) {
                eprintln!("Unknown signal: {id}");
                eprintln!("Use 'traur signals' to list available signal IDs.");
                return 1;
            }
            match shared::config::add_to_ignored(id) {
                Ok(()) => {
                    eprintln!("Ignored: {id}");
                    eprintln!("  Saved to {}", shared::config::config_path().display());
                    0
                }
                Err(e) => { eprintln!("Error: {e}"); 1 }
            }
        }
        (None, Some(cat)) => {
            if shared::signal_registry::category_from_str(cat).is_none() {
                eprintln!("Unknown category: {cat}");
                eprintln!("Valid categories: Metadata, Pkgbuild, Behavioral, Temporal");
                return 1;
            }
            match shared::config::add_category_to_ignored(cat) {
                Ok(()) => {
                    eprintln!("Ignored category: {cat}");
                    eprintln!("  Saved to {}", shared::config::config_path().display());
                    0
                }
                Err(e) => { eprintln!("Error: {e}"); 1 }
            }
        }
        _ => {
            eprintln!("Provide either a signal ID or --category, not both.");
            1
        }
    }
}

fn cmd_unignore(signal_id: Option<&str>, category: Option<&str>) -> i32 {
    match (signal_id, category) {
        (Some(id), None) => {
            match shared::config::remove_from_ignored(id) {
                Ok(()) => {
                    eprintln!("Unignored: {id}");
                    eprintln!("  Saved to {}", shared::config::config_path().display());
                    0
                }
                Err(e) => { eprintln!("Error: {e}"); 1 }
            }
        }
        (None, Some(cat)) => {
            if shared::signal_registry::category_from_str(cat).is_none() {
                eprintln!("Unknown category: {cat}");
                eprintln!("Valid categories: Metadata, Pkgbuild, Behavioral, Temporal");
                return 1;
            }
            match shared::config::remove_category_from_ignored(cat) {
                Ok(()) => {
                    eprintln!("Unignored category: {cat}");
                    eprintln!("  Saved to {}", shared::config::config_path().display());
                    0
                }
                Err(e) => { eprintln!("Error: {e}"); 1 }
            }
        }
        _ => {
            eprintln!("Provide either a signal ID or --category, not both.");
            1
        }
    }
}

fn cmd_clean(package: Option<&str>) -> i32 {
    match shared::cache::clean_git_cache(package) {
        Ok(()) => {
            if let Some(pkg) = package {
                eprintln!("Cleaned cache for: {pkg}");
            } else {
                eprintln!("Cleaned all cached AUR git repos");
            }
            0
        }
        Err(e) => {
            eprintln!("Error cleaning cache: {e}");
            1
        }
    }
}
