# traur

Scans AUR packages before they are built or installed and blocks the ones that
look malicious. It reads the PKGBUILD, the install script, committed files and
the git history, so you don't have to.

<img width="859" height="640" alt="image" src="https://github.com/user-attachments/assets/768915bd-4aa2-4450-96c7-408e73e0d103" />

## Install

From the AUR: [traur](https://aur.archlinux.org/packages/traur) (builds from
source) or [traur-bin](https://aur.archlinux.org/packages/traur-bin)
(prebuilt).

```bash
paru -S traur
traur setup
```

Run `traur setup` once. The pacman hook runs only after `makepkg` has already
run `build()`, so on its own it cannot stop a payload in `build()`.
`traur setup` adds `PreBuildCommand = /usr/bin/traur prebuild` to paru's
config, so every AUR package is scanned before it is built. It shows the change
and asks first.

yay has no pre-build hook. Use the makepkg wrapper instead; it applies the same
rules:

```bash
sudo install -Dm755 /usr/share/traur/makepkg-wrapper.sh /usr/local/bin/makepkg
```

## Verdicts

| Verdict | Meaning | What happens |
|---|---|---|
| TRUSTED, OK | nothing risky in the recipe | builds |
| SKETCHY, SUSPICIOUS | weak evidence | asks `[y/N]` |
| DANGEROUS | risky but done in plain sight: `sudo` of a system command in the build, `npm -g`, code outside the install functions | asks `[y/N]` |
| MALICIOUS | a sign of intent: a hidden command, download-and-run, reading secrets, a backdoor, a takeover update | blocked; `traur allow <pkg>` overrides |
| UNSAFE-TO-CONCLUDE | the scan could not finish (AUR unreachable, unreadable file) | asks; never shown as clean |

Before the build, a verdict that asks stops the build when there is no terminal
to ask on.

## Usage

```bash
traur scan                # scan all installed AUR packages
traur scan <package>      # scan one package (-v shows the matching lines)
traur scan --dir <dir>    # scan a local package directory
traur allow <package>     # whitelist a package
traur clean [package]     # remove cached git clones
```

Daily background scan with a desktop notification when something is flagged:

```bash
systemctl enable --now traur-scan.timer
```

`traur scan --flagged-only --json` exits non-zero when it finds a SUSPICIOUS,
DANGEROUS or MALICIOUS package. The JSON fields are described in
[docs/json-output.md](docs/json-output.md).

Updates are compared against the version you have installed. A new maintainer
or committer plus new code that runs as root is blocked, even when the change
is split over several commits.

## Recent AUR incidents

Every one of these is caught, from an offline sample that CI keeps detected.
Details: [docs/research/aur-incidents-2026.md](docs/research/aur-incidents-2026.md).

| Incident | What it did |
|---|---|
| hellscripter typosquats (Oct 2026) | 400 fake AUR-helper and browser packages: top-level `bash <(curl …)` in `.install` |
| yyay / paur (Oct 2026) | typosquats of yay and paru with the same top-level download-and-run |
| DirtyBlanket (Sep 2026) | persistence: `Restart=always` unit, `enable-linger`, `@reboot` cron |
| ELF wave: storageexplorer-bin, fsearch-bin (Jul–Sep 2026) | ELF binary committed to the AUR repo, run with `sudo` during the build |
| hyprland-fixes, x11-qemu-validation (Aug–Sep 2026) | Tailscale `--ssh`, NOPASSWD sudo, sshd root login, journal wipe |
| gentor (Aug 2026) | `sudo ./setup` in `package()` |
| xsnow (Aug 2026) | hidden install script downloads a binary over Tor and runs it |
| Atomic Arch (Jun 2026) | orphan takeovers; install script runs `npm`/`bun install` of a malicious package, later obfuscated as `b''u''n${IFS}add` |
| rc-file defacement (Jun 2026) | `post_install` appends to every `~/.bashrc` |
| plex-media-player (May 2026) | `npm install crypto-javascript` in a new install script |
| CHAOS RAT (Jul 2025) | `-bin` browser packages running code from an attacker's git repo |

## Accuracy

Measured offline on every package in the AUR (December 2026,
[docs/aur-baseline-2026-12.md](docs/aur-baseline-2026-12.md)):

- **Live packages:** 337 of 119,744 (0.28%) are MALICIOUS and 79 (0.07%) are
  DANGEROUS. Most of them really do something risky without malice, such as
  running their own scripts with `sudo` or `pip install` as root at install
  time.
- **Deleted packages:** all 400 hellscripter typosquats are MALICIOUS from
  their content alone.
- **Known attacks:** all 17 reconstructed 2026 incidents are MALICIOUS.

## Limitations

traur reads the packaging, not the software. It cannot see a payload inside an
upstream tarball or a compromised upstream release. A `-bin` package that
downloads a trojaned binary from the real upstream domain looks normal.
TRUSTED means "nothing in the recipe is suspicious", not "safe".

## Genuine sources

traur is published only from [github.com/Sohimaster/traur](https://github.com/Sohimaster/traur)
and the AUR packages [traur](https://aur.archlinux.org/packages/traur) and
[traur-bin](https://aur.archlinux.org/packages/traur-bin). A fork that shipped
malware (`consav121/traur`) circulated in 2026. To check that a release tarball
was built by this repository:

```bash
gh attestation verify traur-*-x86_64.tar.gz -R Sohimaster/traur
```

## False positives

Open an issue with the package name, `traur --version` and the output of
`traur scan <package> -v`. Every confirmed false positive becomes a test case.

## License

MIT
