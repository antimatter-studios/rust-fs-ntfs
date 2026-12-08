### Changed

- **A copy-repair leaves the source's empty space empty.** `fsck --apply PLAN --to TARGET` and `repair_plan::copy_repair` wrote and flushed every byte of the source, so a 133 MB image holding 4 MB of data cost 133 MB of writes. Blocks of zeroes are now holes in the target. Blocks the plan writes are still written, so applying the plan fills no hole.
