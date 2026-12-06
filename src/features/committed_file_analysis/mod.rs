//! What is committed to the package repository, and how it is declared.
//!
//! An AUR repository holds a build recipe: a PKGBUILD, `.SRCINFO`, maybe an
//! install script, patches and small config files. From late July to September
//! 2026 attackers committed ~43 KB ELF droppers with tool-like names
//! (`validator`, `optimizer`, `linter`) and ran them during the build; one
//! (`fsearch-bin`) stayed live for about two months. None of the 629 benign
//! clones surveyed tracks a native executable, so one is not a convention.
//!
//! `storageexplorer-bin` (August 2026) also hid its dropper behind a second
//! `source=( 'optimizer' )` line placed above the real array, and `xsnow`
//! hid its scriptlet as a dot-file (`.xsnow.install`).

use crate::features::Feature;
use crate::shared::models::PackageContext;
use crate::shared::scoring::{Signal, SignalCategory, SignalRole};

pub struct CommittedFileAnalysis;

impl Feature for CommittedFileAnalysis {
    fn analyze(&self, ctx: &PackageContext) -> Vec<Signal> {
        let mut out = Vec::new();

        for f in ctx.committed_files.iter().filter(|f| f.kind.is_native_executable()) {
            out.push(
                Signal::new("P-COMMITTED-EXECUTABLE", SignalCategory::Pkgbuild, 90)
                    .with_role(SignalRole::Composition)
                    .with_description(format!(
                        "native executable '{}' ({} KB, {:?}) is committed to the package repository; AUR repos hold build recipes, and committed ELF droppers were the July-September 2026 attack",
                        f.name,
                        f.size.div_ceil(1024),
                        f.kind
                    ))
                    .with_line(f.name.clone())
                    .as_gate(),
            );
        }

        if let Some(ref pkgbuild) = ctx.pkgbuild_content {
            let top_level_sources = pkgbuild
                .lines()
                .filter(|l| !l.starts_with(char::is_whitespace))
                .filter(|l| l.starts_with("source=("))
                .count();
            if top_level_sources > 1 {
                out.push(
                    Signal::new("P-DUPLICATE-SOURCE-ARRAY", SignalCategory::Pkgbuild, 30)
                        .with_description(format!(
                            "source=() is assigned {top_level_sources} times at the top level; only the last assignment counts, so an earlier one can hide a file from review"
                        )),
                );
            }

            if let Some(install) = crate::shared::local_scan::declared_install_path(pkgbuild)
                // `.xsnow.install` hides a name; a file called just `.install`
                // is a lazy but common convention.
                && install.rsplit('/').next().is_some_and(|n| n.starts_with('.') && n != ".install")
            {
                out.push(
                    Signal::new("P-INSTALL-HIDDEN-FILE", SignalCategory::Pkgbuild, 60)
                        .with_description(format!(
                            "install script '{install}' is a hidden dot-file (xsnow, August 2026)"
                        ))
                        .with_line(format!("install={install}")),
                );
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::local_scan::{CommittedFile, FileKind};

    fn ctx(pkgbuild: &str, files: Vec<CommittedFile>) -> PackageContext {
        PackageContext {
            name: "x".into(),
            pkgbuild_content: Some(pkgbuild.into()),
            committed_files: files,
            ..Default::default()
        }
    }

    fn file(name: &str, kind: FileKind) -> CommittedFile {
        CommittedFile { name: name.into(), size: 43640, kind }
    }

    #[test]
    fn committed_elf_gates() {
        let sigs = CommittedFileAnalysis.analyze(&ctx("pkgname=x\n", vec![file("optimizer", FileKind::Elf)]));
        assert!(sigs.iter().any(|s| s.id == "P-COMMITTED-EXECUTABLE" && s.is_override_gate));
    }

    #[test]
    fn committed_scripts_and_patches_are_fine() {
        let files = vec![
            file("fix.patch", FileKind::Text),
            file("x.desktop", FileKind::Text),
            file("x.png", FileKind::OtherBinary),
            file("run.sh", FileKind::Script),
        ];
        assert!(CommittedFileAnalysis.analyze(&ctx("pkgname=x\n", files)).is_empty());
    }

    #[test]
    fn duplicate_top_level_source_is_reported_not_gated() {
        let p = "source=( 'optimizer' )\npkgname=x\nsource=(\"https://x/y.tar.gz\")\n";
        let sigs = CommittedFileAnalysis.analyze(&ctx(p, vec![]));
        let s = sigs.iter().find(|s| s.id == "P-DUPLICATE-SOURCE-ARRAY").expect("dup");
        assert!(!s.is_override_gate);
        // A conditional reset inside an if-block is indented and not counted.
        let ok = "source=(\"a\")\nif (( !_x )); then\n  source=()\nfi\n";
        assert!(CommittedFileAnalysis.analyze(&ctx(ok, vec![])).is_empty());
    }

    #[test]
    fn hidden_install_file_is_reported() {
        let sigs = CommittedFileAnalysis.analyze(&ctx("pkgname=xsnow\ninstall=.xsnow.install\n", vec![]));
        assert!(sigs.iter().any(|s| s.id == "P-INSTALL-HIDDEN-FILE"));
        let plain = CommittedFileAnalysis.analyze(&ctx("pkgname=x\ninstall=.install\n", vec![]));
        assert!(plain.is_empty());
    }
}
