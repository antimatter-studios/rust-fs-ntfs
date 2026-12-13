### Added

- Adding a security descriptor to `$Secure:$SDS` can now be planned before anything is written,
  the way Windows does it: byte-identical descriptors reuse the stored security id; anything else
  gets the next id, a 16-byte aligned place that never crosses its 256 KiB region, its mirror copy,
  and its `$SII` and `$SDH` keys. An invalid descriptor, a damaged stream, or an entry whose hash,
  offset or mirror does not verify is refused, and nothing is planned beside it.
- A security descriptor can now be added to a volume's `$Secure` in one step. A byte-identical
  descriptor already stored gives back its id and writes nothing. Anything else is appended to `$SDS`
  with its mirror, and indexed in `$SII` and `$SDH`, so a file can be given the new id. Everything
  that can refuse is checked before the first byte is written: an invalid descriptor, a damaged
  stream, a `$SDS` this writer cannot place the entry in, an append past the stream's allocation,
  and both index inserts. A step that fails after writing has begun puts back the steps before it.
- `rust-ntfs security-id <image> <path> sd:<hex>` gives a file a security descriptor written out in
  hexadecimal. `$Secure` reuses the id of an identical descriptor it already holds, or adds this one,
  and the file takes that id.
