### Fixed

- **On Windows `fsck.ntfs` recognises a hard link to the volume as the volume
  itself** (#1668). `--plan` and `--to` compared canonical paths, which two
  hard links to one file do not share, so the refusal said only that the file
  already exists.
