### Fixed

- **A log replay that was stopped and run again now leaves `$MFTMirr` matching the records it replayed.** The second run found each record already written, changed nothing, and so copied nothing to the mirror before it emptied the log.
