### Fixed

- **A resumed in-place repair refuses a volume the plan was not made from (#1397).** `resume_in_place`, `fs_ntfs_repair_resume_in_place` and `fsck.ntfs --apply --in-place --resume` compared only the bytes in the plan's ranges, so another volume holding the same bytes was written. The device's size and volume serial number are now checked before anything is written, by a new apply too; the C ABI answers `EINVAL`.
- **A new in-place apply refuses a journal that already holds bytes (#1397).** `apply_in_place` wrote its header over an earlier journal, which could hold the only copy of that apply's preimages. It now returns `InPlaceError::JournalNotEmpty`.
- **The C ABI in-place repair holds its journal exclusively (#1397).** A journal another holder had was opened and written; it is now refused with nothing written, as the CLI already did.
