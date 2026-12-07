### Security

- **`serde_json` moves to 1.0.157, which closes two advisories.**
  RUSTSEC-2026-0649 (a `RawValue` deserialized from a `Map` skipped
  validation) and RUSTSEC-2026-0650 (a maliciously crafted `Value` could
  overflow the stack) both land on 1.0.151, which `criterion` pulls in as a
  dev-dependency, so `cargo deny --all-features check` failed every run.
  1.0.157 fixes both, and `criterion`'s `1.0` requirement already allows it.
