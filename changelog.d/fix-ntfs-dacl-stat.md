### Breaking

The next release is **0.14.0**, not 0.13.1: `read::Stat` has a new public field,
and `chore check:semver` refuses the change otherwise.

- **`read::Stat` has a new public field, `mode`** (#1691). An exhaustive struct
  literal no longer compiles. It carries the POSIX mode derived from `$LXMOD` or
  the file's security descriptor DACL.

### Fixed

- **`stat` derives its POSIX mode from the stored security descriptor and `$LXMOD`.** The C ABI stat, the facade and the CLI no longer hard-code 0644/0755: they evaluate the file's `$SECURITY_DESCRIPTOR` or `$Secure:$SDS` entry (through `$SII`) for the owner, group and Everyone classes, fold `FILE_ATTRIBUTE_READONLY` into the write bits, and fail closed when the descriptor is missing or unsupported.
