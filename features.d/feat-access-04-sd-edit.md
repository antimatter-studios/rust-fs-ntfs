## Writing

| A security descriptor edited (owner, group, DACL protection, allow/deny ACE inserted at an index or removed) with every unrelated byte kept, previewed and refused when the bytes changed since the preview | Supported; Windows makes the same edits through its own ACL APIs and reads the same SDDL and ACE bytes | Unreleased | #1586 | `descriptor_edit::tests`, `security_descriptor_windows_oracle.rs::windows_makes_the_same_descriptor_edits` |
