### Added

- Open a borrowed NTFS image with `NtfsVolume::open_slice`, or pass a
  `block_io::SliceDevice` to a low-level reader. Neither needs a temporary
  file or a copy of the image (#1687).

### Thanks

- Thank you to @manysuq for contributing the borrowed-slice device and
  `open_slice`, carried here from #1687.
