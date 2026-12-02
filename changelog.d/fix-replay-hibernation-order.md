### Fixed

- `fsck` and a mount that replays `$LogFile` plan the replay first, and look for Windows' hibernation on the volume both as it is and as the replay leaves it, before they write anything. A replay cut short could lose a block of the root folder, and both then refused a volume its log could repair. A `hiberfil.sys` that only the log held was not seen, and the volume was written.
- `fsck.ntfs -y` refuses a volume Windows is hibernated on whose `$LogFile` holds work, and writes nothing. It replayed the log.
- A volume is taken as not hibernated only when that is shown: the whole root folder was read and has no `hiberfil.sys`, or its header is all zeros or begins `wake`. A folder that could not be searched read as one without it, and any header but `hibr` and `HIBR` as not hibernated.
- A saved repair plan is not applied or resumed on a volume Windows is hibernated on. `replay_logfile`, `reset_logfile`, setting or clearing the dirty flag and the other calls that write to a volume by its path, the C functions and `fs.ntfs set dirty` included, refuse one too. The `_io` functions below them, which look for nothing, name `refuse_hibernated_io` to call first.
