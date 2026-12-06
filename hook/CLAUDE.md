# Hook

ALPM (pacman) hook integration for automatic pre-install scanning.

## Files

- `traur.hook` — ALPM hook definition, installed to `/usr/share/libalpm/hooks/`
- `traur-configure.hook` — after installing or upgrading pacman or either traur package, runs `configure-pacman-hook.sh` to enable `NetworkAccess = allowed` in the shipped hook when libalpm supports it
- `traur-hook.rs` — Hook binary entry point, compiled as a separate binary

## How it works

1. pacman triggers the hook before any Install or Upgrade transaction
2. ALPM passes matched package names to `traur-hook` via stdin (one per line)
3. `traur-hook` filters out official repo packages using `pacman -Sl`
4. Batch-fetches AUR metadata to identify which packages actually exist on AUR; packages not found (e.g. local `-debug` split packages) are skipped with an info message
5. Remaining AUR packages are scanned silently (progress indicator only)
5. After all scans, a tier summary is printed (counts per tier)
6. Decision logic:
   - **All TRUSTED/OK**: prints "All packages look clean.", exits 0 — no prompt
   - **SKETCHY, SUSPICIOUS or DANGEROUS**: prints detail for flagged packages, prompts [y/N]
   - **MALICIOUS**: prints detail, hard-blocks (exit 1), must whitelist to proceed
   - **Scan errors**: hard-blocks (exit 1), fail-closed
7. `AbortOnFail` in the hook definition causes pacman to abort on exit 1

## Installation

```bash
sudo install -Dm644 hook/traur.hook /usr/share/libalpm/hooks/traur.hook
```

The hook binary is installed as `/usr/bin/traur-hook` by the package.
For a manual install, run `sudo bash hook/configure-pacman-hook.sh` after copying the hook.

## Pre-build scanning

The hook runs after `makepkg` has built the package. `traur prebuild [DIR]`
(src/prebuild.rs) scans before the build and exits 1 to stop it, with the
same decisions as the hook (TRUSTED/OK continue, SKETCHY/SUSPICIOUS/DANGEROUS/Unknown
ask on /dev/tty, MALICIOUS blocks unless `traur allow`). It is used as:

- paru's `PreBuildCommand` (section `[bin]`), installed by `traur setup`;
- `makepkg-wrapper.sh` for yay, which delegates to it.

It runs `scan --dir` plus `coordinator::enrich_from_git` on the helper's clone,
so the update check compares against the installed version.

## Design decisions

- **Silent on clean**: TRUSTED/OK packages produce only a summary count. Detail is shown only for SKETCHY+ packages. No prompt when all packages are clean.
- **Only MALICIOUS hard-blocks**: SKETCHY, SUSPICIOUS and DANGEROUS prompt the user [y/N] but don't require whitelisting. Only MALICIOUS packages force `traur allow` to proceed.
- **Fail closed**: If a scan errors out (git clone timeout, network failure, etc.), the hook blocks the transaction. Unscanned packages are not allowed through. Git operations have a 30-second timeout to prevent indefinite hangs. Packages not found on AUR are skipped (not treated as errors) since they are locally-built packages (e.g. `-debug` split packages).
- **Official repo skip**: `pacman -Sl` is fast and reliable for filtering. AUR packages are not in sync databases.
