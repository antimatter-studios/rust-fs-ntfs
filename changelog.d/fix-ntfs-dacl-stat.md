### Fixed

- **`stat` derives its POSIX mode from the stored security descriptor and `$LXMOD`.** The C ABI stat, the facade and the CLI no longer hard-code 0644/0755: they evaluate the file's `$SECURITY_DESCRIPTOR` or `$Secure:$SDS` entry (through `$SII`) for the owner, group and Everyone classes, fold `FILE_ATTRIBUTE_READONLY` into the write bits, and fail closed when the descriptor is missing or unsupported.
