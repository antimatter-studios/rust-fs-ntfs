### Added

- Adding a security descriptor to `$Secure:$SDS` can now be planned before anything is written,
  the way Windows does it: byte-identical descriptors reuse the stored security id; anything else
  gets the next id, a 16-byte aligned place that never crosses its 256 KiB region, its mirror copy,
  and its `$SII` and `$SDH` keys. An invalid descriptor, a damaged stream, or an entry whose hash,
  offset or mirror does not verify is refused, and nothing is planned beside it.
