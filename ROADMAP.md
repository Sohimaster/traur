# Roadmap

## ~~GitHub stars checking~~ (done)
Fetch star count from the upstream GitHub repo (parsed from PKGBUILD `url=`). Low or zero stars on a package claiming to be popular is a trust signal. Helps distinguish legitimate projects from throwaway repos.

## ~~Recent AUR comments checking~~ (done)
Pull recent comments from the AUR package page and scan for keywords indicating bugs, errors, or malware reports. User reports are an early warning signal that often surfaces before maintainers act.

## ~~Show signals report for all packages~~ (done)
Currently the detailed signals breakdown only appears for sketchy/suspicious/malicious tiers. Show it for all packages (including trusted/ok) so users always see what was analyzed.

## ~~PKGBUILD diff checking~~ (done)
On update, diff the new PKGBUILD against the previously cached version. Flag newly introduced suspicious patterns, removed checksums, or significant structural changes. Catches supply-chain attacks that slip malicious lines into an otherwise trusted package.

## ~~`-bin` source verification~~ (done)
Cross-reference PKGBUILD `url=` (upstream project) against `source=()` download domains. Flag when a `-bin` package downloads from a different GitHub org/domain than the declared upstream. Catches fork impersonation and attacker-controlled repos masquerading as official releases.

## ~~Hook fail-open fix~~ (done)
The ALPM hook continues the transaction if `build_context` errors (e.g. git clone hangs). Add timeouts to git operations and fail closed — block the transaction on scan failure rather than silently bypassing. This is a security bug, not a feature.

## ~~Scan before `build()`~~ (done, 0.8.0)
`traur setup` installs `traur prebuild` as paru's `PreBuildCommand`; the makepkg wrapper for yay delegates to it. The pacman hook alone fires after `build()` has run.

## ~~Judge updates against the installed version~~ (done, 0.8.0)
New committer or AUR maintainer plus new root-time code (unusual install commands, changed hook or committed binary) gates. Diff checks compare against the installed version, so a payload split over commits is one change.

## ~~Close cheap evasions~~ (done, 0.8.0)
Constant variables and wrapper functions are resolved before analysis; committed Python/Perl/JS helpers the build runs are checked; `-bin` packages running code from another org's git source gate.

## Deliberately not planned
Measured against effort, these were cut (December 2026 security plan): hook privilege separation and Landlock/seccomp sandboxing (Rust code; tree-sitter is OSS-Fuzz fuzzed), a single analysis engine rewrite, sandboxed dynamic builds, signed threat-intel bundles, an AUR-wide watch service, reproducible builds. Revisit if the project gains maintainers or a real incident shows the gap.
