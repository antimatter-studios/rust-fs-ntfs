### Fixed

- **`fs.ntfs write --at` and `fs.ntfs truncate` accept a file whose unnamed
  `$DATA` lives only in an extension record (#1328).** A base record full
  of named streams and EAs moves the whole `$DATA` attribute out when it
  goes non-resident. The driver writes and resizes such a stream through
  the `$ATTRIBUTE_LIST`, but both verbs read the attribute's flags from the
  base record alone and refused the file with "no unnamed $DATA in the base
  record". They now read the flags from the record the list names for the
  stream's first extent.
