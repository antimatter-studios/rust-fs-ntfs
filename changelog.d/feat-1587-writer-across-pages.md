### Added

- **The native `$LogFile` writer records a change whose record runs across
  log pages.** `logfile_write::append_resident_update` no longer refuses a
  record longer than what is left of its log page: the record continues on
  the pages after it, flagged and headed as Windows writes them, and both
  this crate's reader and an independent decoder read it whole. A record
  that would wrap past the log's end is still refused.
- **The native `$LogFile` writer can roll a change back before its
  transaction ends.** `logfile_write::append_abandoned_resident_update`
  records a resident change, then the compensation record that writes the
  old bytes back, then the record that ends the transaction. The
  compensation is laid out as Windows lays out every compensation record in
  a Windows-made log, and a restart leaves the change undone, with nothing
  left to undo twice.
