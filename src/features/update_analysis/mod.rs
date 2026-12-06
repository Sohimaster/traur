//! Changes since the version the user has installed (see
//! `shared::update_baseline`), judged together with who made them.
//!
//! The Atomic Arch campaign adopted orphaned packages and pushed an install
//! script that ran `npm install` as root. Each part is ordinary on its own:
//! maintainers change, install scripts change. Together — new hands and new
//! code that runs as root — they are the attack.
//!
//! | Signal | Meaning | Gate |
//! |---|---|---|
//! | `T-UPDATE-OWNERSHIP-CHANGE` | new commit author or AUR maintainer since the baseline | no (provenance) |
//! | `T-UPDATE-NEW-ROOT-CODE` | unusual new install commands, changed `.hook`, changed committed executable | no (30) |
//! | `T-TAKEOVER-RISKY-UPDATE` | both of the above | yes |
//! | `T-TAKEOVER-UPDATE-CHANGE` | ownership change plus an ordinary install edit, a new source domain or dropped checksums | no (60) |

use crate::features::Feature;
use crate::features::command_analysis::is_usual_install_command;
use crate::features::pkgbuild_diff_analysis::{check_checksum_removed, check_source_domain_changed};
use crate::shared::models::PackageContext;
use crate::shared::scoring::{Signal, SignalCategory, SignalRole};

pub struct UpdateAnalysis;

impl Feature for UpdateAnalysis {
    fn analyze(&self, ctx: &PackageContext) -> Vec<Signal> {
        let Some(b) = &ctx.update_baseline else {
            return Vec::new();
        };
        if b.up_to_date {
            return Vec::new();
        }
        let mut out = Vec::new();

        // Who changed.
        let mut owners = Vec::new();
        if let Some((old, new)) = &b.maintainer_change {
            owners.push(format!("AUR maintainer changed from {old} to {new}"));
        }
        if !b.new_authors.is_empty() {
            owners.push(format!("new commit author(s) {}", b.new_authors.join(", ")));
        }
        let ownership = !owners.is_empty();
        if ownership {
            out.push(
                Signal::new("T-UPDATE-OWNERSHIP-CHANGE", SignalCategory::Temporal, 20)
                    .with_role(SignalRole::Provenance)
                    .with_description(format!("since {}: {}", b.label, owners.join("; "))),
            );
        }

        // What runs as root that did not before. The package's own helpers
        // (`foo-setup` in package `foo`) are not unusual.
        let stem = ctx
            .name
            .trim_end_matches("-bin")
            .trim_end_matches("-git")
            .to_string();
        let unusual: Vec<&String> = b
            .new_install_commands
            .iter()
            .filter(|c| !is_usual_install_command(c) && !(stem.len() >= 3 && c.contains(&stem)))
            .collect();
        let mut root_code = Vec::new();
        if !unusual.is_empty() {
            let what = if b.install_added { "new install script runs" } else { "install script now runs" };
            root_code.push(format!(
                "{what} {}",
                unusual.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
            ));
        }
        if !b.changed_hooks.is_empty() {
            root_code.push(format!("pacman hook(s) added or changed: {}", b.changed_hooks.join(", ")));
        }
        if !b.changed_executables.is_empty() {
            root_code.push(format!(
                "committed executable(s) added or changed: {}",
                b.changed_executables.join(", ")
            ));
        }
        if !root_code.is_empty() {
            out.push(
                Signal::new("T-UPDATE-NEW-ROOT-CODE", SignalCategory::Temporal, 30)
                    .with_role(SignalRole::Capability)
                    .with_description(format!("since {}: {}", b.label, root_code.join("; "))),
            );
        }

        if ownership && !root_code.is_empty() {
            out.push(
                Signal::new("T-TAKEOVER-RISKY-UPDATE", SignalCategory::Temporal, 92)
                    .with_role(SignalRole::Composition)
                    .with_description(format!(
                        "package changed hands since {} ({}) and the update adds code that runs as root ({})",
                        b.label,
                        owners.join("; "),
                        root_code.join("; ")
                    ))
                    .as_gate(),
            );
            return out;
        }

        if ownership {
            let mut weaker = Vec::new();
            if !b.new_install_commands.is_empty() {
                weaker.push("install script changed".to_string());
            }
            if let (Some(now), Some(then)) = (ctx.pkgbuild_content.as_deref(), b.pkgbuild.as_deref()) {
                let mut s = Vec::new();
                check_source_domain_changed(now, then, &mut s);
                check_checksum_removed(now, then, &mut s);
                weaker.extend(s.into_iter().map(|s| s.description));
            }
            if !weaker.is_empty() {
                out.push(
                    Signal::new("T-TAKEOVER-UPDATE-CHANGE", SignalCategory::Temporal, 60)
                        .with_role(SignalRole::Composition)
                        .with_description(format!(
                            "package changed hands since {} ({}) and the update changes how it is fetched or installed: {}",
                            b.label,
                            owners.join("; "),
                            weaker.join("; ")
                        )),
                );
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::update_baseline::UpdateBaseline;

    fn run(b: UpdateBaseline, pkgbuild: &str) -> Vec<Signal> {
        let ctx = PackageContext {
            name: "foo".into(),
            pkgbuild_content: Some(pkgbuild.into()),
            update_baseline: Some(b),
            ..Default::default()
        };
        UpdateAnalysis.analyze(&ctx)
    }

    fn base() -> UpdateBaseline {
        UpdateBaseline {
            label: "installed 1.0-1 (abc1234)".into(),
            from_installed: true,
            pkgbuild: Some("pkgname=foo\nsource=(https://example.org/foo.tar.gz)\nsha256sums=(abc)\n".into()),
            ..Default::default()
        }
    }

    fn gated(s: &[Signal]) -> bool {
        s.iter().any(|s| s.is_override_gate)
    }

    #[test]
    fn new_hands_plus_new_root_code_gates() {
        let b = UpdateBaseline { new_authors: vec!["mallory".into()], install_added: true, new_install_commands: vec!["npm".into()], ..base() };
        assert!(gated(&run(b, "pkgname=foo\n")));
        let b = UpdateBaseline { maintainer_change: Some(("alice".into(), "mallory".into())), changed_hooks: vec!["x.hook".into()], ..base() };
        assert!(gated(&run(b, "pkgname=foo\n")));
        let b = UpdateBaseline { new_authors: vec!["mallory".into()], changed_executables: vec!["optimizer".into()], ..base() };
        assert!(gated(&run(b, "pkgname=foo\n")));
    }

    #[test]
    fn either_half_alone_does_not_gate() {
        let b = UpdateBaseline { new_authors: vec!["newmaint".into()], ..base() };
        let s = run(b, "pkgname=foo\n");
        assert!(!gated(&s) && s.iter().any(|s| s.id == "T-UPDATE-OWNERSHIP-CHANGE"));
        let b = UpdateBaseline { new_install_commands: vec!["npm".into()], ..base() };
        let s = run(b, "pkgname=foo\n");
        assert!(!gated(&s) && s.iter().any(|s| s.id == "T-UPDATE-NEW-ROOT-CODE"));
    }

    #[test]
    fn new_hands_with_ordinary_install_edits_or_source_moves_is_noted_not_gated() {
        let b = UpdateBaseline { new_authors: vec!["newmaint".into()], new_install_commands: vec!["systemctl".into(), "foo-setup".into()], ..base() };
        let s = run(b, "pkgname=foo\n");
        assert!(!gated(&s));
        assert!(s.iter().any(|s| s.id == "T-TAKEOVER-UPDATE-CHANGE"));
        let b = UpdateBaseline { new_authors: vec!["newmaint".into()], ..base() };
        let s = run(b, "pkgname=foo\nsource=(https://evil.example/foo.tar.gz)\nsha256sums=(SKIP)\n");
        assert!(!gated(&s));
        assert!(s.iter().any(|s| s.id == "T-TAKEOVER-UPDATE-CHANGE"), "{s:?}");
    }

    #[test]
    fn up_to_date_reports_nothing() {
        let b = UpdateBaseline { up_to_date: true, new_authors: vec!["x".into()], ..base() };
        assert!(run(b, "pkgname=foo\n").is_empty());
    }
}
