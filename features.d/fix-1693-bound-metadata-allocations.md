## Reading

| Metadata allocation bounds for hostile attribute lengths | Supported: `$UpCase` reads its fixed 128 KiB window, full compressed and metadata reads validate declared lengths against the volume, device and a capped fallible buffer, and oversized claims return an error | Unreleased (#1694) | #1693 | `src/upcase.rs`, `src/read.rs` unit tests |
