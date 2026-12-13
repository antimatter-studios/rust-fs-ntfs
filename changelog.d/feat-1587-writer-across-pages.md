### Added

- **The native `$LogFile` writer records a change whose record runs across
  log pages.** `logfile_write::append_resident_update` no longer refuses a
  record longer than what is left of its log page: the record continues on
  the pages after it, flagged and headed as Windows writes them, and both
  this crate's reader and an independent decoder read it whole. A record
  that would wrap past the log's end is still refused.
