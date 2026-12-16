### Added

- `sds::SiiEntry` reads a `$Secure:$SII` entry's data: the hash, security
  id, `$SDS` offset and size of the descriptor it points at.
  `sds::descriptor_for_sii` reads that descriptor as Windows does: the
  primary copy at the offset `$SII` names, when its header is byte for byte
  the `$SII` value and its hash holds, else its mirror 256 KiB on. A copy
  that disagrees with `$SII`, or an offset in a mirror region, is refused
  with the offset named (#1586).

### Fixed

- `fs.ntfs acl show` resolves a file's security id through `$Secure:$SII`.
  It used to take the first verified `$SDS` entry carrying the id, so when
  `$SDS` held two entries with one id it could show a descriptor Windows
  does not apply, and it showed one for an id `$SII` has no entry for,
  which Windows treats as no descriptor (#1586).
