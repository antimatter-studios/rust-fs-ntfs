### Added

- **A salvage plan can carry the file's name and times.** `NtfsAdapter::plan_metadata` returns the candidate's name and the base record's created, modified and accessed FILETIMEs, in decimal, for `Plan::metadata`. Times are left absent when zero, and when the record cannot be read, does not validate or has another sequence number than the candidate's (#1390).
- **`FILE` records and `INDX` blocks can be carved from a volume with no `$MFT` map to trust.** `PrimitiveAPI::carve_file_records` looks for the signatures wherever a record or index block could start, in bounded calls that say where to go on, and reports unreadable byte ranges. Each candidate keeps its damage and says whether it lies in `$MFTMirr`'s slots. `reconstruct_relationships` reports competing slots, extension records and the state of their base, names and index entries with the state of the record and parent they refer to (stale sequence, not in use, missing, ambiguous), cross-linked clusters, runs past the volume, and disagreements with a given `$Bitmap`. The result is never marked complete (#1393).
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
