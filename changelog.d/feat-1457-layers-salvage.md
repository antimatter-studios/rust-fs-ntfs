### Added

- **The layers salvage adapter carves records outside the live `$MFT`.**
  `NtfsAdapter::find_candidates` finds a file record wherever its signature
  starts on a 512-byte boundary of the scanned range: one the live `$MFT`
  maps keeps its number, and one found anywhere else, such as an orphaned
  copy in free space or a record a damaged `$MFT` no longer reaches, is
  marked `carved` and numbered by its own header. When neither `$MFT` nor
  `$MFTMirr` gives a map, every record is carved instead of the scan
  finding nothing.
- **Named streams are salvage candidates.** Each alternate data stream is a
  candidate of its own, named `file:stream`, located at the attribute
  holding its first extent, in the base record or in an extension record
  the `$ATTRIBUTE_LIST` names; its walk joins every extension, and a torn
  extension record makes it `Broken`. A candidate's detail names its
  stream, its base record's offset and its extension records.
- `NtfsVolume::streams` lists a file's `$DATA` streams with their sizes, and
  `NtfsVolume::read_stream_at` reads one, following the `$ATTRIBUTE_LIST`.

### Changed

- `NtfsCandidate` has four new fields (`stream`, `recordOffset`, `carved`,
  `extensions`); serialized candidates without them still read. A scan's
  candidates come in the order they lie on the source, and a stopped scan
  resumes one byte past the last candidate it streamed.
