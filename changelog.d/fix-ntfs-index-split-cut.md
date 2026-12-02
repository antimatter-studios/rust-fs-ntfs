### Fixed

- **A power cut while a directory's index block was splitting no longer hides names that were already there.** The split used to rewrite the full block in place, keeping only its lower half, before the directory pointed at the block holding the upper half; a cut between the two left those names unreachable. Both halves now go to new blocks, and the old block is left whole until the pointer to the new ones has been written.
