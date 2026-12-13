## Checking and recovery

| Bounded MFT inventory lists each record's hard links and parent folders (`mft_inventory`, `fs.ntfs inventory`) | Supported; every name Windows created matches a link whose parent is the root folder, sequence included, on a Windows-made volume with reused slots; malformed records are flagged, and the decoder is fuzzed | Unreleased (#1629) | #1588 | `mft_inventory_windows_oracle.rs::inventory_references_are_the_ones_windows_reports` |
