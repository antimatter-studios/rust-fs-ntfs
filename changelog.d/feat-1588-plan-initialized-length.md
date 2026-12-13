### Added

- **A salvage plan states a stream's data and initialized sizes.**
  `NtfsAdapter::plan` rebuilds a candidate's stream from its walk, with the
  name and times `plan_metadata` gives. When the walk is complete, the plan's
  final length is the data size and its valid length the initialized size, so
  a consumer can tell the bytes the file holds from the zeros NTFS reads past
  what was ever written. An incomplete walk's plan states neither.
