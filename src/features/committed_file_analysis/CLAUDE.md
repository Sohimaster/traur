# committed_file_analysis

What is committed to the package repository and how it is declared.

- `P-COMMITTED-EXECUTABLE` (gate): an ELF/PE/Mach-O file tracked in the AUR repo.
  The July–September 2026 wave committed ~43 KB ELF droppers; 0 of 629 benign
  clones track one. For a clone, files come from `git ls-files`
  (`local_scan::tracked_files`, only ever run on traur's own cache clones). For a
  `--dir` scan, only local `source=()` entries count, because a build directory
  also holds downloaded AppImages and binaries.
- `P-DUPLICATE-SOURCE-ARRAY` (30): more than one unindented `source=(`. The
  storageexplorer-bin trick; benign packages do it too, so it never gates.
- `P-INSTALL-HIDDEN-FILE` (60): `install=.name.install` (xsnow). A file named
  just `.install` is a lazy convention and is exempt.
