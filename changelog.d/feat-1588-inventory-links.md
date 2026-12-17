### Added

- **The MFT inventory lists each record's names and the folders they are in
  (#1588).** Every inventory entry, and every `fs.ntfs inventory` record line,
  now carries each `$FILE_NAME` in the record: the parent folder's file
  reference with its sequence number, the namespace, and the name. The name's
  UTF-16 code units are kept as they are on disk, so a name that is not valid
  UTF-16 is not lost. A record whose attributes do not parse to their end is
  flagged as damaged instead of being skipped or failing the batch.
