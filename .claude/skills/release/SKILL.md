---
name: release
description: Full release workflow for traur. Bumps version, builds, creates GitHub release with binary tarball, updates sha256sums, and pushes to both AUR repos (traur and traur-bin).
disable-model-invocation: true
user-invocable: true
allowed-tools: Bash, Read, Edit, Write, Grep, Glob
argument-hint: <version e.g. 0.3.0>
---

# traur Release Workflow

Release version **$ARGUMENTS** — execute each step sequentially. **Stop immediately if any step fails.**

## Step 0: Validate

1. Confirm `$ARGUMENTS` matches semver format `X.Y.Z` (digits only). If invalid, print usage and stop.
2. Read `Cargo.toml` and extract the current version. Confirm `$ARGUMENTS` differs from it. If same, stop.
3. Run `git status --porcelain` and confirm the main repo working tree is clean. If dirty, show status and stop.
4. Run `git -C aur status --porcelain` and `git -C aur-bin status --porcelain` — both must be clean.
5. Run `git -C aur fetch && git -C aur status -sb` (same for `aur-bin`): the local AUR checkouts must not be behind `origin/master`. If behind, fast-forward first.

## Step 1: Run tests

```bash
cargo test
```

If any test fails, stop.

## Step 2: Bump versions

Edit these files, replacing the OLD version with `$ARGUMENTS`:

1. **`Cargo.toml`** — change `version = "OLD"` to `version = "$ARGUMENTS"`
2. **`pkg/PKGBUILD`** — change `pkgver=OLD` to `pkgver=$ARGUMENTS` AND set `pkgrel=1`
3. **`pkg/PKGBUILD-bin`** — change `pkgver=OLD` to `pkgver=$ARGUMENTS` AND set `pkgrel=1`

Run `cargo check` to verify Cargo.toml is valid.

## Step 3: Build release

```bash
cargo build --release
```

Verify both binaries exist:
```bash
ls -la target/release/traur target/release/traur-hook
```

## Step 4: Commit, tag, push to GitHub

```bash
git add Cargo.toml Cargo.lock pkg/PKGBUILD pkg/PKGBUILD-bin
git commit -m "bump v$ARGUMENTS"
git tag v$ARGUMENTS
git push origin main
git push origin v$ARGUMENTS
```

## Step 5: Wait for the release workflow

Pushing the tag runs `.github/workflows/release.yml`, which builds the binary tarball on
GitHub, checks its contents, creates the release and attaches
`traur-$ARGUMENTS-x86_64.tar.gz` plus `.sha256`. **Do not build or upload a tarball
locally**: the workflow uploads with `--clobber`, so a local tarball's checksum would not
match what users download.

```bash
id=$(gh run list --workflow release.yml --limit 1 --json databaseId,headBranch -q '.[0].databaseId')
gh run watch "$id" --exit-status
```

If the run fails, stop and show `gh run view "$id" --log-failed`.

## Step 6: Verify the release asset

```bash
mkdir -p /tmp/traur-release-$ARGUMENTS && cd /tmp/traur-release-$ARGUMENTS
gh release download v$ARGUMENTS -R Sohimaster/traur --clobber
sha256sum -c traur-$ARGUMENTS-x86_64.tar.gz.sha256
tar tzf traur-$ARGUMENTS-x86_64.tar.gz
cd -
```

## Step 7: Update sha256sums — source PKGBUILD

Download the GitHub-generated source tarball twice and confirm both hashes match:

```bash
curl -sL "https://github.com/Sohimaster/traur/archive/v$ARGUMENTS.tar.gz" | sha256sum | cut -d' ' -f1
```

Edit `pkg/PKGBUILD` — replace the old `sha256sums=('...')` value with the new hash.

## Step 8: Update sha256sums — binary PKGBUILD

Use the checksum the workflow published, never a locally built tarball:

```bash
cut -d' ' -f1 /tmp/traur-release-$ARGUMENTS/traur-$ARGUMENTS-x86_64.tar.gz.sha256
```

Edit `pkg/PKGBUILD-bin` — replace the old `sha256sums=('...')` value with the new hash.

Then build both packages in a scratch directory before anything goes to the AUR
(`makepkg -f` with `pkg/PKGBUILD`, and with `pkg/PKGBUILD-bin` copied to `PKGBUILD`).
The source build runs `cargo test` in `check()`. Stop if either fails.

## Step 9: Commit and push sha256 updates

```bash
git add pkg/PKGBUILD pkg/PKGBUILD-bin
git commit -m "update sha256sums for v$ARGUMENTS"
git push origin main
```

## Step 10: Push to AUR — source package (traur)

**Ask the user for confirmation before proceeding.**

```bash
cp pkg/PKGBUILD aur/PKGBUILD
cd aur && makepkg --printsrcinfo > .SRCINFO && cd ..
```

Read `aur/.SRCINFO` and verify it looks correct (version matches, deps are right).

```bash
cd aur && git add PKGBUILD .SRCINFO && git commit -m "update to v$ARGUMENTS" && git push origin master && cd ..
```

Note: AUR only accepts pushes to `master`. Verify with `git -C aur branch` first.

## Step 11: Push to AUR — binary package (traur-bin)

**Ask the user for confirmation before proceeding.**

```bash
cp pkg/PKGBUILD-bin aur-bin/PKGBUILD
cd aur-bin && makepkg --printsrcinfo > .SRCINFO && cd ..
```

Read `aur-bin/.SRCINFO` and verify it looks correct.

```bash
cd aur-bin && git add PKGBUILD .SRCINFO && git commit -m "update to v$ARGUMENTS" && git push origin master && cd ..
```

## Step 12: Cleanup and summary

Remove the downloaded release files:
```bash
rm -r /tmp/traur-release-$ARGUMENTS
```

Print summary:
```
Release v$ARGUMENTS complete:
  GitHub: https://github.com/Sohimaster/traur/releases/tag/v$ARGUMENTS
  AUR (traur): pushed
  AUR (traur-bin): pushed
```
