### Fixed

- **A log replay that was stopped and run again now leaves `$MFTMirr` matching the records it replayed.** From 0.8.0 to 0.10.2, the second run found each record already written, changed nothing, and so copied nothing to the mirror before it emptied the log: records 0 to 3 could then differ from their `$MFTMirr` copies. A record the log names and finds already written is now copied to the mirror when its copy there differs, and each such record is first checked against where this volume's `$MFT` has it, so a log that is not this volume's is refused before anything is written.
