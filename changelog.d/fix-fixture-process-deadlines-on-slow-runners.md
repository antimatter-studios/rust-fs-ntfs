### Fixed

- The fixture-process deadline cases tolerate a busy Windows runner's
  interpreter start. Three runs failed with every check passing: `125 != 124`
  after `the owned fixture process did not exit after termination`, "no ready
  file", and "the descendant never started", in the `blocked dotnet` phase and in
  `test_timeout_kills_descendants_not_just_the_parent`. A 3-second phase and a
  1-second child are below what a scanned Windows runner needs to start Python,
  so the checks moved together with the runner's speed: the child's deadline is
  8 s against the descendant's 15 s marker, and the phase is 20 s against the
  leaf's 40 s marker, so the watchdog still lands after `ready` and before the
  marker in both cases, which is what those tests exist to prove.
