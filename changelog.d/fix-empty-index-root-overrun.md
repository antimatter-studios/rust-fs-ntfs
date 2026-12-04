### Fixed

- **Adding a name to an empty folder no longer damages its record, and is no longer wrongly refused.** When the folder's record had no room for the name, eight zero bytes were written past the end of its index. In some folders with an `$ATTRIBUTE_LIST`, the create reported success and saved a record without its end marker. In other folders, the create or mkdir failed with "no 0xFFFFFFFF end marker found", for example for a long name in a new folder that itself has a long name, on a volume with 1 KiB records.
