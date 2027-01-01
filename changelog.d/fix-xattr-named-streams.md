### Fixed
- `fs.ntfs xattr` lists and reads NTFS named data streams as POSIX `user.*` xattrs, as ntfs-3g presents them; native `$EA` listing and reads are unchanged.
