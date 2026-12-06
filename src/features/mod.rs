pub mod aur_comments_analysis;
pub mod bin_source_verification;
pub mod checksum_analysis;
pub mod command_analysis;
pub mod committed_file_analysis;
pub mod eval_analysis;
pub mod git_history_analysis;
pub mod github_stars;
pub mod gtfobins_analysis;
pub mod install_script_analysis;
pub mod maintainer_analysis;
pub mod malicious_list;
pub mod metadata_analysis;
pub mod name_analysis;
pub mod orphan_takeover_analysis;
pub mod pkgbuild_analysis;
pub mod pkgbuild_diff_analysis;
pub mod pipe_chain_analysis;
pub mod shell_analysis;
pub mod source_url_analysis;
pub mod update_analysis;

use crate::shared::models::PackageContext;
use crate::shared::scoring::Signal;

/// Trait implemented by every analysis feature.
/// Each feature receives a PackageContext and returns signals it detected.
pub trait Feature {
    fn analyze(&self, ctx: &PackageContext) -> Vec<Signal>;
}

/// Returns all registered features.
pub fn all_features() -> Vec<Box<dyn Feature>> {
    vec![
        Box::new(pkgbuild_analysis::PkgbuildAnalysis),
        Box::new(install_script_analysis::InstallScriptAnalysis),
        Box::new(source_url_analysis::SourceUrlAnalysis),
        Box::new(checksum_analysis::ChecksumAnalysis),
        Box::new(metadata_analysis::MetadataAnalysis),
        Box::new(name_analysis::NameAnalysis),
        Box::new(maintainer_analysis::MaintainerAnalysis),
        Box::new(orphan_takeover_analysis::OrphanTakeoverAnalysis),
        Box::new(git_history_analysis::GitHistoryAnalysis),
        Box::new(shell_analysis::ShellAnalysis),
        Box::new(eval_analysis::EvalAnalysis),
        Box::new(pipe_chain_analysis::PipeChainAnalysis),
        Box::new(command_analysis::CommandAnalysis),
        Box::new(committed_file_analysis::CommittedFileAnalysis),
        Box::new(update_analysis::UpdateAnalysis),
        Box::new(gtfobins_analysis::GtfobinsAnalysis),
        Box::new(bin_source_verification::BinSourceVerification),
        Box::new(malicious_list::MaliciousListAnalysis),
        Box::new(pkgbuild_diff_analysis::PkgbuildDiffAnalysis),
        Box::new(github_stars::GitHubStars),
        Box::new(aur_comments_analysis::AurCommentsAnalysis),
    ]
}
