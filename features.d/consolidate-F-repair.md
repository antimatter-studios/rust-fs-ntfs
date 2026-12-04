## Reading

| A FILE record, index block or log page whose update sequence array lies over the record header or reaches the first stride's protected tail | Refused by name, on read and on write | Unreleased (#NEWPR) | #1392 | `mft_io` USA geometry tests; `tests/small_records_4kn_windows.rs` |

## Writing

remove: Truncate resident `$DATA`

| Resize resident `$DATA`: cut, zero-extended and promoted, by path (`truncate`) and by record number (`truncate_by_record_number`) | Supported | Unreleased (#NEWPR) | #1398 | `positional_writes.rs`, `resident_resize_by_record.rs` |

## Checking and recovery

| In-place repair apply and resume: a device of another size or volume serial, a new apply into a journal that holds bytes, and (C ABI) a journal another holder has | Refused with the device and journal unchanged; a resume accepts the serial the plan itself writes | Unreleased (#NEWPR) | #1397 | `repair_in_place_identity.rs`, `windows_interrupted_fixture.rs` |
| Rescue of a block device in the logical sector size it reports (Linux, Android, macOS): a zero or unreadable boot sector keeps that size; a boot sector, given size or archive that disagrees is refused | Experimental; graded against a test double only, not yet on real 4096-byte media; Windows devices report no size | Unreleased (#NEWPR) | #1400 | `rescue_device_sector.rs` |
