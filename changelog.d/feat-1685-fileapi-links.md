### Added

- Symlinks and mount points are reported as `NodeKind::Symlink` by the layers
  `FileAPI` and their targets read through `read_link`; other reparse tags are
  `NodeKind::Special` (#1685).
