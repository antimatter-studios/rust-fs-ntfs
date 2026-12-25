### Added

- Open a borrowed NTFS image with `NtfsVolume::open_slice`, or pass a
  `block_io::SliceDevice` to a low-level reader. Neither needs a temporary
  file or a copy of the image (#1684).
