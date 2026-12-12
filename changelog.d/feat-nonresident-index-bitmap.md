### Added

- **A directory whose `$Bitmap:$I30` is non-resident grows and shrinks.**
  Windows moves the index bitmap out of a full directory record. Adding names
  that need new index blocks, and removing names so blocks are freed, now
  writes the bitmap in its own clusters instead of refusing with "growing a
  non-resident `$Bitmap:$I30` is not supported". The new blocks are marked in
  use before anything routes to them, and replaced blocks are freed only after
  the routing has landed. A bitmap split over several records, or one that
  would need more clusters than it has, is still refused unchanged.
