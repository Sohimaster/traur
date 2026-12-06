# JSON output

`traur scan --json` prints one object per package. Stable fields: `score`,
`tier` (`Trusted`, `Ok`, `Sketchy`, `Suspicious`, `Dangerous`, `Malicious`,
`Unknown`), `signals[].id`, `override_gate_fired`, `status` (`complete` or
`incomplete`), `reason`, and `schema_version` (currently 2).

`Unknown` means the scan could not finish (missing inputs). It is not a
verdict and must not be read as clean.

Provenance fields: `installed_version` from pacman, `scanned_version` from the
checked-out `.SRCINFO`, and `scanned_commit` from its Git HEAD when available
(otherwise null). These identify recipe metadata, not installed binary
contents. `scanned_recipe_sha256` hashes the exact PKGBUILD and install script
strings read by the scanner, in that order: each absent input contributes a zero
byte; each present input contributes a one byte, its UTF-8 byte length as an
unsigned 64-bit big-endian integer, and its UTF-8 bytes. Downloaded sources and
built package contents are outside this digest, so equality does not prove an
installed package is safe or matches a build.
