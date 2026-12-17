### Fixed

- **`access_check::explain` names no privilege right for `MAXIMUM_ALLOWED` unless the request asked for it explicitly (#1586).** Windows `AccessCheck` leaves `SeTakeOwnershipPrivilege` and `SeSecurityPrivilege` out of `MAXIMUM_ALLOWED`, so the explanation of `WRITE_OWNER` and `ACCESS_SYSTEM_SECURITY` now follows the DACL, the owner rule or says unmatched, matching the decision.
