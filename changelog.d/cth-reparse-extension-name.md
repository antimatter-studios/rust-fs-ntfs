### Fixed

- **A reparse or size change reaches every directory entry of a file with
  many names (#1491).** A name the `$ATTRIBUTE_LIST` puts in an extension
  record was missed: its directory entry kept the old reparse tag, packed
  EA size or file size while the change reported success. `read_file_names`
  left such names out, and now gives them too.
