### Fixed

- **The release tarball carries its attribution.** It now ships `NOTICE`,
  which names the Windows data the binary embeds, and
  `THIRD-PARTY-LICENSES.md`, the licence and notice files of every crate the
  command-line tools link, beside `LICENSE-APACHE` and `LICENSE-MIT`. Before,
  it shipped only this crate's own licences.
