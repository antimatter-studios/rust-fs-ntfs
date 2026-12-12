## Reading

| A parsed security descriptor taken apart into owned parts (header, SIDs, ACLs, each ACE's fields or exact unknown payload) and rebuilt from them, byte for byte, with absent, null and empty ACLs kept apart | Supported; Windows-made descriptors rebuilt identically, accepted by `IsValidSecurityDescriptor` and read as the same SDDL | Unreleased (#1601) | #1586 | `security_descriptor::tests`, `security_descriptor_windows_oracle.rs::windows_authored_descriptors_round_trip_through_owned_parts` |
