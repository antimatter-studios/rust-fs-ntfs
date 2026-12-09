### Fixed

- **The job memory report stops its sampler.** The sampler runs under
  `setsid` and waits on its own `sleep`, so a SIGTERM to the shell alone was
  handled only when that sleep returned, and the script guard sometimes found
  the sampler still alive after the report ("not ok the sampler N outlived the
  report"). The report now terminates the sampler's process group, and the
  process on its own where `setsid` made no new group.
