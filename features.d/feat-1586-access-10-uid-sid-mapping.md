## Interfaces

| `unix_metadata::token_for(meta, mapping, supplementary_gids)`: an explicit UID/GID-to-SID mapping builds an access token for a file's WSL metadata | Experimental: the owner, primary group and complete supplementary groups map to enabled SIDs with Everyone added, deny ACEs on supplementary groups apply, and an unmapped or absent ID is refused | Unreleased (#1688) | #1586 | `src/unix_metadata.rs` (`an_explicit_id_mapping_builds_a_token_that_respects_deny_aces_on_supplementary_groups`, `unmapped_ids_are_refused_instead_of_bypassing_policy`) |
