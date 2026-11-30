### Fixed

- **A rescue of a block device works in the device's logical sector size.** On Linux and Android block devices and macOS disk devices, a zero or unreadable boot sector no longer drops a 4096-byte device to 512-byte sectors. A boot sector, a `--sector-size` or an archive that disagrees with the device is refused, naming both sizes. `fs.ntfs rescue --offset` must be a whole number of device sectors. `RescueSource` gains `logical_sector_size`, which defaults to `None`.
