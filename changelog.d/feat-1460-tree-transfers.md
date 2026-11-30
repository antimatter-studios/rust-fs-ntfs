### Added

- **`fs.ntfs export --recursive` copies a directory tree out of the
  image.** It goes through the shared bounded tree transfer: each file is
  read a chunk at a time (a compressed one, one compression unit at a time),
  published only when complete, and reported. `--max-depth` bounds the walk,
  reparse points are reported and never followed, and an encrypted file is
  refused by name while its siblings continue.
- **`fs.ntfs export --verify`** reads each staged file back and checks its
  length and SHA-256 before publishing it.
- **`fs.ntfs import --recursive` imports a local directory tree.**
  Directories merge, and each file is staged, synced and renamed like a
  single import. A refused or failed item, such as a name Windows cannot
  hold or an existing name spelled differently, leaves its siblings
  imported and nothing of its own. `--preserve=times` sets each file's
  times. `--recursive` with `--verify` or stdin is refused by name.
