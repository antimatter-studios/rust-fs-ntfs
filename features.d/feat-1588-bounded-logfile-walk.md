## Checking and recovery

| Read-only `$LogFile` record walk from a device (`evidence::walk_logfile`), a log page at a time, never the whole log | Supported; walks the same records as a whole-log read on all 15 Windows interrupted captures, with no single read over 64 KiB | Unreleased (#1623) | #1588 | `journal_evidence_readonly.rs::walking_the_log_reads_it_a_page_at_a_time_and_finds_what_a_whole_read_finds` |
