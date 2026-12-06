# traur

Trust scoring for AUR packages, written in Rust. Analyzes PKGBUILDs, install scripts, source URLs, metadata, and git history to score how much you should trust a package before installing it. Includes an ALPM hook that automatically scans packages before any install or upgrade transaction.

<img width="859" height="640" alt="image" src="https://github.com/user-attachments/assets/768915bd-4aa2-4450-96c7-408e73e0d103" />




## Installation

```bash
paru -S traur
```

## Setup: scan before the build

**Run this once after installing:**

```bash
traur setup
```

The pacman hook runs at `PreTransaction`, which is **after** `makepkg` has run
`build()`, so on its own it cannot stop a payload in `build()`. `traur setup`
adds `PreBuildCommand = /usr/bin/traur prebuild` to your paru config (it shows
the change and asks first; it never replaces an existing `PreBuildCommand`).
paru then scans every AUR package in its build directory before building it:

| Verdict | What happens |
|---|---|
| TRUSTED, OK | builds |
| SKETCHY, SUSPICIOUS, DANGEROUS, inconclusive | asks `[y/N]` on the terminal |
| MALICIOUS | stopped before `build()` runs; `traur allow <pkg>` to override |

yay has no pre-build hook. `traur setup` prints the command for the makepkg
wrapper, which calls `traur prebuild` with the same rules and only acts inside
yay/paru build caches:

```bash
sudo install -Dm755 /usr/share/traur/makepkg-wrapper.sh /usr/local/bin/makepkg
```

## Usage

```bash
traur setup               # scan AUR packages before they are built (paru)
traur scan                # scan all installed aur packages
traur scan <package>      # scan a package
traur scan --dir <dir>    # scan a package directory (PKGBUILD, .install, committed files, git history)
traur allow <package>     # whitelist a package
traur clean [package]     # remove cached git clones
```

The package ships a `traur-scan.timer` for unattended scanning:

```bash
systemctl enable --now traur-scan.timer   # daily, notifies when packages are flagged
```

Or run it yourself from cron with exit status as the signal (non-zero when a
SUSPICIOUS, DANGEROUS or MALICIOUS package is found):

```bash
traur scan --flagged-only --json
```

## How it works

19 independent features emit scored signals per package. Each signal carries a
**role** that decides whether it can lower the score:

- **Fact** — a declaration or a normal AUR packaging convention (shipping a
  systemd unit, installing a pacman hook, `SKIP` checksums on a `-bin` package).
  Reported, never scored. This is why normal packages stop being flagged.
- **Capability** — the code can do something (download, decode, execute).
- **Composition** — linked capabilities inside one region, such as reading
  `~/.ssh` and sending it out, or downloading, decoding and executing. May gate.
- **Provenance** — metadata, git and GitHub facts. Suppressors only.

Only compositions and the audited override list can gate. A gate that shows
intent (a hidden command name, download-and-run, reading secrets, a backdoor, a
takeover update) makes the package **MALICIOUS**. A gate for something risky
done in plain sight (`sudo rm` or `sudo chmod` in the build, `npm -g`, code
outside the install functions) makes it **DANGEROUS**: you are asked, not
blocked. `sudo` that runs the package's own code (`sudo ./setup`) stays
MALICIOUS; that is how the gentor and committed-binary attacks worked. That split
is what lets traur catch real payloads without treating packaging conventions as
evidence: `eval "$pkgver"` is a fact because there is no command substitution,
while `eval "$(curl ... | base64 -d | bash)"` is a composition.

| Feature | What it checks |
|---------|---------------|
| PKGBUILD analysis | Dangerous shell code |
| Install script analysis | Suspicious .install hooks |
| Source URL analysis | Untrusted source domains |
| Checksum analysis | Missing, skipped, or weak checksums |
| Metadata analysis | AUR votes, popularity, maintainer status |
| Name analysis | Typosquatting and brand impersonation |
| Maintainer analysis | New accounts, batch uploads |
| Orphan takeover analysis | Submitter != maintainer, orphan takeover patterns |
| Git history analysis | New network code, author changes |
| Shell analysis | Beyond-regex obfuscation (var concat, indirect exec, data blobs) |
| GTFOBins analysis | Legitimate binary abuse |
| Bin source verification | -bin package source domain vs upstream URL mismatch |
| Eval analysis | Classifies the `eval` argument: expansion vs command substitution |
| Command analysis | Parses scripts into commands (tree-sitter-bash): obfuscated command names, `bash <(curl)`, download-then-run, `sudo` in `build()`, install-time `npm`/`bun`/`pip`, backdoor and persistence changes, unusual install-script commands |
| Committed files | Native executables committed to the AUR repo, duplicate `source=()` arrays, hidden install scripts; Python/Perl/JS helpers the build runs that fetch or decode code and evaluate it |
| Update analysis | Compares the update with the version **you have installed**: a new maintainer or committer plus new root-time code (unusual install commands, a changed pacman hook or committed binary) gates |
| Pipe-chain analysis | Download/decode into an interpreter, credential exfiltration |
| Malicious list | Published AUR compromise list, with a stale-cache fallback |
| GitHub stars | Upstream repository existence and popularity |
| AUR comments | Security-relevant reports in package comments |
| PKGBUILD diff | Changes against the previous version, adoption-aware |

## Local scans

`traur scan --dir <path>` analyses a package directory as a whole: the PKGBUILD,
the `.install` script pacman will execute, and committed `source=()` files, which
land in `$srcdir` and can be `source`d at build time. `--pkgbuild <file>` does the
same for the file's directory. Reads are confined to the package directory, and
anything not analysed is reported rather than silently skipped.

## Inconclusive scans

When input is missing — the AUR is unreachable, a PKGBUILD cannot be read — traur
reports `UNSAFE-TO-CONCLUDE` (`"tier": "Unknown"`), not a verdict. It is not
`TRUSTED` (nothing was verified) and not `SUSPICIOUS` (nothing was judged). The
hook offers three answers: allow once, allow for this session, or stop. A session
allow applies only to inconclusive scans, is stored root-owned, and expires on the
next successful AUR fetch or reboot; `TRAUR_ALLOW_OFFLINE=1` is the unattended form.
A scored MALICIOUS verdict in the same transaction still blocks.

## Testing

```bash
cargo test --locked
```

The suite runs offline. `tests/corpus/` holds 57 real AUR packages (the
false-positive budget) and 24 incident-derived malicious samples (the recall floor);
`tests/corpus_cases.rs` asserts policy against them, and
`tests/bypass_regressions.rs` pins the behaviours that were previously silent.

## Detection coverage

Command names are resolved before they are judged: `x=curl; $x … | sh`,
`cmd=(curl -fsSL); "${cmd[@]}" …` and one-line wrapper functions
(`_dl() { curl -fsSL "$1"; }`) are expanded the way bash would.

Detection is derived from real AUR incidents. The 2026 incidents and how each is
caught are documented in [docs/research/aur-incidents-2026.md](docs/research/aur-incidents-2026.md);
each has an offline sample in `tests/corpus/malicious/` that CI keeps detected.

| Incident | Shape | Caught by |
|---|---|---|
| Atomic Arch, wave 1–2 (Jun 2026) | orphan takeover; `.install` runs `npm install atomic-lockfile` / `bun install js-digest`, nodejs in `depends`; or a shipped ALPM `.hook` | `P-PKG-MANAGER-AT-INSTALL`, campaign package names |
| Atomic Arch, wave 3 (Jun 2026) | `b''u''n${IFS}add`, `$'\x62\x75\x6e'` | `SA-OBFUSCATED-COMMAND` (the command name is decoded, then judged) |
| plex-media-player (May 2026) | `npm install crypto-javascript` in a new install script | `P-PKG-MANAGER-AT-INSTALL` |
| rc-file defacement (Jun 2026) | `post_install` appends to every `~/.bashrc` | `P-INSTALL-BACKDOOR` |
| ELF wave, storageexplorer-bin, fsearch-bin (Jul–Sep 2026) | ~43 KB ELF committed to the AUR repo, run with `sudo` during the build; duplicate `source=()` | `P-COMMITTED-EXECUTABLE`, `SA-PRIV-ESC-IN-BUILD` |
| xsnow (Aug 2026) | hidden `.xsnow.install` downloads a binary over Tor and runs it | `SA-DOWNLOAD-THEN-EXEC`, `P-INSTALL-HIDDEN-FILE` |
| hyprland-fixes, x11-qemu-validation (Aug–Sep 2026) | Tailscale `--ssh`, NOPASSWD sudo, preset passwords, sshd root login, journal wipe | `P-INSTALL-BACKDOOR` |
| gentor (Aug 2026) | `sudo ./setup` in `package()` | `SA-PRIV-ESC-IN-BUILD` |
| DirtyBlanket (Sep 2026) | `Restart=always` unit, `enable-linger`, `@reboot` cron | `P-INSTALL-BACKDOOR` (combination) |
| yyay / paur typosquats (Oct 2026) | top-level `bash <(curl web.archive.org/…)` in `.install`, real upstream tarball | `SA-SUBST-DOWNLOAD-EXEC`, `P-INSTALL-TOPLEVEL-CODE` |
| mdbtools (Oct 2025) | `curl … -o /usr/lib64/lib….so; setsid …` | `SA-DOWNLOAD-THEN-EXEC` |
| fake google-chrome (Jul 2025) | install script writes a launcher running `python -c "$(curl …)"` | `SA-SUBST-DOWNLOAD-EXEC` (heredocs written to executables are parsed) |
| CHAOS RAT (Jul 2025) | browser `-patch-bin` packages running code from an attacker's git repo | `B-BIN-FOREIGN-CODE-EXEC` (a `-bin` package runs code from a git source of another GitHub org) |
| Orphan takeovers in general | adopted package, next update adds root-time code | `T-TAKEOVER-RISKY-UPDATE` (compared against the installed version, so splitting the payload over several commits does not hide it) |

Categories: download-and-execute, reverse shells, credential theft, persistence mechanisms, privilege escalation, C2/exfiltration, cryptocurrency mining, code obfuscation, kernel module and eBPF loading, build- and install-time package-manager installs, environment variable theft, system reconnaissance.

### Measured accuracy (December 2026)

Measured on **every package in the AUR** (the archlinux/aur mirror, scanned
offline; details in [docs/aur-baseline-2026-12.md](docs/aur-baseline-2026-12.md)):

- **Live packages:** a gate fired on 416 of 119,744 (0.35%; 0.7.0: 811), mostly
  packages that really run `sudo` in the build, install with `npm -g`/`pip` as
  root, or run code outside install functions. 1,048 (0.9%) score SKETCHY or
  SUSPICIOUS.
- **Deleted packages:** 400 removed AUR-helper and browser typosquats from the
  October 2026 hellscripter campaign are all MALICIOUS from content alone.
- **2026 incident shapes:** 17 of 17 reach MALICIOUS, as do the two real
  hellscripter revisions and the real `storageexplorer-bin` revision in the
  corpus.

### Limitations

traur reads the packaging, not the software. It cannot see a payload inside an
upstream tarball or a compromised upstream release (mdbtools' `Makefile.am`,
malicious GitHub Actions upstream). A `-bin` package that downloads a trojaned
binary from the real upstream domain looks normal. Treat TRUSTED as "nothing
in the recipe is suspicious", not as a guarantee.

## Reporting false positives

Open an issue with the package name, `traur --version` and the output of
`traur scan <package> -v`. Every confirmed false positive becomes a case in
`tests/corpus/benign/`, so it stays fixed.

traur is published only from [github.com/Sohimaster/traur](https://github.com/Sohimaster/traur)
and the AUR packages `traur` and `traur-bin`. A fork that shipped malware
(`consav121/traur`) circulated in 2026; do not install traur from anywhere else.
Release tarballs carry GitHub build provenance; to check that one was built by
this repository's release workflow:

```bash
gh attestation verify traur-*-x86_64.tar.gz -R Sohimaster/traur
```

## License

MIT

JSON scan provenance includes `installed_version` from pacman, `scanned_version`
from the checked-out `.SRCINFO`, and `scanned_commit` from its Git HEAD when
available (otherwise null). These identify recipe metadata, not installed binary
contents. `scanned_recipe_sha256` hashes the exact PKGBUILD and install script
strings read by the scanner, in that order: each absent input contributes a zero
byte; each present input contributes a one byte, its UTF-8 byte length as an
unsigned 64-bit big-endian integer, and its UTF-8 bytes. Downloaded sources and
built package contents are outside this digest, so equality does not prove an
installed package is safe or matches a build.
