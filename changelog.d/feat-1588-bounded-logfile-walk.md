### Changed

- **`evidence::walk_logfile` reads `$LogFile` a page at a time (#1588).**
  It read the whole log into memory before walking it, so inspecting a
  device cost as much memory as its log was long. It now holds only the
  restart and tail-copy pages and reads each record page when a record needs
  it, never more than one log page in a single read, and walks the same
  records with the same refusals as before.
