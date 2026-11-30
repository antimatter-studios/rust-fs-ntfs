### Added

- **`fs.ntfs import --preserve=times` keeps the source's times.** The
  modification and access times are written into the staged file before it
  is renamed, so PATH appears with them. `--preserve=links`, `sparse` and
  `xattrs` are refused with exit 3, by name, before the image is written;
  `--preserve=times` with stdin is a usage error. `fs.ntfs export` accepts
  `--preserve` too, and refuses every value with exit 3, since it keeps no
  metadata yet.

### Fixed

- **`fs.ntfs export` never writes over the image it reads.** A destination
  that is the backing image, by its own name or another link to it, is
  refused before anything is staged, even with `--replace`, which used to
  publish the exported file over the volume. `fs.ntfs import` uses the same
  check for its source, which now also covers Windows and a second device
  node for the same disk.
