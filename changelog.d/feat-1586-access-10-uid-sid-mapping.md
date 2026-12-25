### Added

- **An explicit UID/GID-to-SID mapping builds an access token.** `SidMapping` and `token_for` map the file's `$LXUID` to the token user and its `$LXGID` plus every supplementary GID to enabled group SIDs, adding Everyone, so deny ACEs on supplementary groups apply and an unmapped ID is refused rather than bypassing the descriptor's policy.
