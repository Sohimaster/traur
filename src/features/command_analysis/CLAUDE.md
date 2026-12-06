# command_analysis

Judges **commands**, not text, using `shared::shell_commands` (tree-sitter-bash).
Every check exists because a 2026 AUR incident passed the regex rules; the module
doc in `mod.rs` maps each signal to its incident.

## Surfaces

- **Build surface** (`analyze_build_text`): PKGBUILD, and committed local sources
  that are shell (`.sh`, shell shebang, or `source`d by the PKGBUILD). Compilers,
  package managers into `$pkgdir`, downloads are normal here.
- **Install surface** (`analyze_install_text`): `.install` scripts (`IS-` prefix)
  and the `Exec` lines of shipped ALPM `.hook` files (`LS-` prefix, routed by
  `coordinator::analyze_local_source`). Runs as root after install; the normal
  vocabulary is small and listed in `INSTALL_VOCABULARY`.

## Signals

| Signal | Surface | Gate |
|---|---|---|
| `SA-OBFUSCATED-COMMAND` | both | yes: quote-split, `$'\xNN'`, `$IFS`, escaped letters, string-slicing expansions in the command name. Variable-assembled names (`${_arch}-cmake`) are `NameForm::Assembled` and do not count |
| `SA-SUBST-DOWNLOAD-EXEC` / `SA-SUBST-DECODE-EXEC` | both | yes: `bash <(curl)`, `bash -c "$(curl)"`, `eval "$(… \| base64 -d)"` |
| `SA-INLINE-FETCH-EXEC` | both | yes: `python -c`/`perl -e`/`node -e` program that fetches or decodes **and** executes |
| `SA-DOWNLOAD-THEN-EXEC` | both | yes: `curl -o X` / `wget -O X` / `git clone D`, then X or D/* executed |
| `SA-CREDENTIAL-READ` | both | yes (92, below exfil's 95): ~/.ssh, ~/.gnupg, browser profiles, wallets |
| `SA-MINER-RUN` | both | yes: miner binary with pool arguments |
| `SA-PRIV-ESC-IN-BUILD` | build | yes (MALICIOUS): sudo/doas/pkexec/run0/`su -c` running the package's own code (`./x`, `$srcdir/x`, an interpreter or `make` on a relative script) |
| `SA-SUDO-IN-BUILD` | build | yes (DANGEROUS): sudo of a system command (`sudo rm -rf /opt/x`, `sudo chmod`) |
| `SA-GLOBAL-PKG-INSTALL` | build | yes (DANGEROUS): `npm -g`, `pip --user`/`--break-system-packages` with no destination (`--prefix`, `$pkgdir`, `$srcdir`) |
| `P-PKG-MANAGER-AT-INSTALL` | install | yes: npm/bun/pnpm/yarn/pip/gem/cargo/npx install |
| `P-INSTALL-TOPLEVEL-CODE` | install | yes (DANGEROUS alone): commands outside functions, except `TOPLEVEL_HARMLESS` (`tput`, `read`, …) |
| `P-INSTALL-BACKDOOR` | install | yes: any strong indicator, or two weak ones |
| `P-INSTALL-ACCESS-CHANGE` | install | no: a single weak indicator |
| `P-INSTALL-UNLISTED-COMMAND` | install | no (40): commands outside `INSTALL_VOCABULARY`, own functions, own binaries |

## Before analysis

Both entry points run `shell_commands::resolve_constants` first, so
`x=curl; $x`, `cmd=(npm install); "${cmd[@]}"`, `$a$b` and
`_dl() { curl -fsSL "$1"; }; _dl u` are judged as the commands they are.

`analyze_run_script` covers committed Python/Perl/Ruby/JS/PHP/Lua helpers
that the PKGBUILD runs (`python3 helper.py`, `./helper` with such a shebang):
fetching or decoding code **and evaluating it** (`exec(`, `eval(`,
`compile(`, `Function(`…) gates as `LS-SA-INLINE-FETCH-EXEC`. The evaluated
line must contain the download/decode or a name assigned from one (followed
through plain assignments): Chromium's DEPS `eval(condition)` and
`re.compile(` do not count. Shelling out
(`subprocess`, `system`) does not count: build scripts do that.

## Calibration

`cargo run --release --example corpus_survey -- <dirs of package dirs>` prints
obfuscation hits, sudo in functions, top-level install commands and the install
command histogram. Run it over `~/.cache/traur/git` before widening any list.
Strong backdoor indicators had zero hits in 110 benign install scripts; weak ones
(SUID for chrome-sandbox, linger) occur legitimately.
