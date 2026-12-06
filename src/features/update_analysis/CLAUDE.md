# update_analysis

Judges an update by **who** made it together with **what** it adds, compared
against the version the user has installed (`shared::update_baseline`).

## Baseline

- Installed: the commit whose `.SRCINFO` version equals pacman's installed
  version; for `-git` packages (pkgver computed at build time) the last commit
  before the installed package's build date.
- Not installed (new install, bench, corpus): the previous commit.
- When the baseline is the installed version, `prior_pkgbuild_content` is set to
  it, so `pkgbuild_diff_analysis` also sees every commit since install: a
  payload split over two commits is one change.

## Signals

| Signal | Meaning | Gate |
|---|---|---|
| `T-UPDATE-OWNERSHIP-CHANGE` | new commit author (name or email) or AUR maintainer changed since the installed version | no |
| `T-UPDATE-NEW-ROOT-CODE` | unusual new install commands (outside `command_analysis::is_usual_install_command`, not the package's own helpers), changed `.hook`, changed committed executable | no (30) |
| `T-TAKEOVER-RISKY-UPDATE` | both | yes (92) |
| `T-TAKEOVER-UPDATE-CHANGE` | ownership change plus ordinary install edits, a new source domain, or checksums dropped | no (60) |

## Maintainer memory

Git author names are whatever the pusher typed. The AUR maintainer field is
recorded per package in `~/.cache/traur/maintainers.tsv` **only when the
installed version is the current one**, so an attacker's adoption is never
recorded as the trusted state. The hook runs as root and keeps its own copy.

## Calibration

On 913 cached clones (previous-commit baseline): 15 new authors, 2 notes
(`T-TAKEOVER-UPDATE-CHANGE`), 0 gates.
