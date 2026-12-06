# Plan

What traur is for, where it stands, and what comes next. Finished work is in
`CHANGELOG.md`; the reasoning behind individual checks is in the `CLAUDE.md`
next to each feature.

## Goal

Stop a malicious AUR package before its code runs, without crying wolf on
normal packages. Every 2026 AUR attack worked because nobody read the
PKGBUILD; traur reads it for you.

## How it decides

- **Signals, not keywords.** Commands are parsed (tree-sitter-bash), so
  `c""url`, `$x` set to `curl`, or a wrapper function do not hide anything.
- **Packaging conventions are facts.** A systemd unit, a pacman hook, `SKIP`
  checksums on a `-git` package add no risk.
- **Four outcomes that matter:**
  - **MALICIOUS:** a sign of intent: hiding a command, download-and-run,
    reading secrets, backdoors, a takeover update. Blocked until `traur allow`.
  - **DANGEROUS:** risky but done in plain sight: `sudo` of a system command
    in the build, `npm -g`, code outside the install functions. Asks first.
  - **SKETCHY / SUSPICIOUS:** weaker evidence. Asks first.
  - **UNSAFE-TO-CONCLUDE:** the scan could not finish (network, unreadable
    files). Never shown as clean or as guilty. Asks first.
- **Scan before `build()`.** paru's `PreBuildCommand` (`traur setup`) or the
  makepkg wrapper for yay; the pacman hook is the last line, after the build.
- **Updates are judged against what you have installed.** New hands plus new
  root-time code blocks.

## Where it stands (December 2026)

- All 17 reconstructed 2026 incidents and every real malicious revision in the
  corpus are MALICIOUS.
- On the whole live AUR, a MALICIOUS verdict hits about 0.35% of packages,
  most of them really doing something risky
  (`docs/aur-baseline-2026-12.md`).
- CI runs the test suite and the corpus on every push; release tarballs carry
  build provenance.

## Next

1. **Compromise list by revision, not by name.** 1,815 live packages are
   blocked only because their name is on the Atomic Arch list, though most
   were cleaned since. Match the compromised commits or date range instead.
   Needs a decision.
2. **`SECURITY.md`.** How to report a bypass privately, and which install
   sources are genuine (an impostor fork existed).
3. **Keep measuring.** Re-run the whole-AUR baseline before each release and
   triage every new gate firing; it found 46 false positives and a
   400-package campaign the first time.
4. **`.SRCINFO` cross-check** (low priority). A `.SRCINFO` that disagrees with
   its PKGBUILD about sources or the install script is worth a signal.

## Not doing

- **Running untrusted code to learn more:** no `makepkg --printsrcinfo`, no
  sandboxed builds as a gate.
- **Machine learning or popularity scores as a verdict:** too few attacks to
  learn from, and votes do not mean safe.
- **Commit signature checks:** the AUR does not sign commits.
- **Making it easier to dismiss a block:** `traur allow` is deliberate.
