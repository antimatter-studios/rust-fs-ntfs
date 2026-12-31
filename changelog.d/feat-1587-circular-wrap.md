### Added

- The native journal writer records a resident change whose record runs past the last `$LogFile` page onto the first record page of the next lap, and reserves the room for it through the wrap.
