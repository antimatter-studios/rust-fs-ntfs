### Added

- `chore prove` runs every task the Linux CI jobs run (formatting, both clippy targets, the `$LogFile` decoder, the shell and PowerShell script tests, the unit, fixture-free, operation-sequence, readonly, Python ABI, interrupted-bootstrap, full-suite, integration, ASan, kernel and CLI tiers, the Darwin cross-build and semver) one after another, keeps going after a failure, and ends with a verdict naming each task and its log. A script test fails when a Linux CI command has no task in `prove`.
