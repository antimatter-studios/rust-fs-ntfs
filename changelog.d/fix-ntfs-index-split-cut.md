### Fixed

- **A power cut while a directory's index block was splitting no longer hides names that were already there.** The split used to rewrite the full block in place, keeping only its lower half, before the directory pointed at the block holding the upper half; a cut between the two left those names unreachable. Both halves now go to new blocks, and the old block is left whole until the pointer to the new ones has been written.
- **Listing a directory, finding a name to remove, rename or patch now follow the index from its root, not every allocated block.** A block a cut left allocated after its names moved is no longer listed twice or removed from in place of the live copy. The salvage adapter still reads every allocated block, so it keeps showing such names.
