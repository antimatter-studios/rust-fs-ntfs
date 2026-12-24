### Fixed

- **A journal append no longer overwrites records a restart still needs.**
  `logfile_write` reserves room for a change and its rollback before it
  writes, and refuses a full log, leaving it as it was. It used to run over
  the oldest live records of a log that had wrapped and report success.
