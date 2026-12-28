### Fixed

- **Hostile metadata lengths no longer drive unbounded allocations.** `$UpCase` is read as its fixed 128 KiB window, full-value and compressed attribute reads validate declared lengths against the volume, device and a 256 MiB cap, and buffers allocate fallibly so oversized claims return an error instead of aborting.
