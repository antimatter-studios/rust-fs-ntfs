### Added

- **A directory moves into another directory with its children.** `write::move_to` keeps the directory's record, adds its new name in the parent before dropping the old one, and refuses a move into itself or below itself without changing the volume.
