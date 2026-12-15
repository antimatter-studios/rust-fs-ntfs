### Fixed

- The finished-phases case gives its child 90 seconds instead of 20. It runs
  twenty phases at 30 seconds each, and a busy Windows runner needs seconds to
  start the interpreter and run each phase: run 49426413981 killed the child at
  `124 != 0` with every phase inside its own deadline, so the case reported a
  timeout where the run it exists to prove was normal.
