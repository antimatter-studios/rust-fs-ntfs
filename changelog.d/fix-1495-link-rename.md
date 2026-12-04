### Fixed

- **Renaming a hard link no longer renames the file's name in another
  directory (#1495).** A file linked as `/same` and `/d/same` holds two
  `$FILE_NAME`s called `same`. A rename looked its name up by spelling
  alone, so renaming one link renamed the other directory's `$FILE_NAME`
  too, and a rename to a name of another length also wrote the renamed
  link's directory over the other's parent. The other directory still
  listed `same`, but the file no longer had that name. A rename now changes
  only the `$FILE_NAME` whose parent is the directory in the path.
