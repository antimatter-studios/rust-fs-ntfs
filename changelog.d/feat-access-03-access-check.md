### Added

- `access_check::access_check(sd, token, desired, mapping)` decides a request
  as Windows' `AccessCheck` does, for an explicit token: its user, its groups
  with their enabled and deny-only attributes, and its enabled
  `SeSecurityPrivilege` and `SeTakeOwnershipPrivilege`. Generic rights are
  mapped first, ACEs are read in order, inherit-only ACEs are skipped, a null
  DACL grants everything and an empty one nothing, and the owner may read and
  write the DACL unless an OWNER RIGHTS ACE says otherwise. `MAXIMUM_ALLOWED`
  is supported. The host's own identity conveys nothing. A descriptor holding
  a policy that is not evaluated (a callback or unknown DACL ACE, or a
  mandatory label, resource attribute or scoped policy in the SACL) is
  refused with the ACE's index, never guessed (#1586).
