### Fixed

- `fsck` and a mount that replays `$LogFile` plan the replay first, and look for Windows' hibernation on the volume both as it is and as the replay leaves it, before they write anything. A replay cut short could lose a block of the root folder, and both then refused a volume its log could repair. A `hiberfil.sys` that only the log held was not seen, and the volume was written.
- `fsck.ntfs -y` refuses a volume Windows is hibernated on whose `$LogFile` holds work, and writes nothing. It replayed the log.
