## Writing

| A named-stream delete whose owner's quota entry is missing, corrupt or undercharged | Supported: the $Q refund is preflighted before the stream, record times or owner usage change, so a refusal leaves the image byte-identical | Unreleased (#1689) | #510 | `quota_charge.rs::deleting_a_named_stream_with_an_undercharged_owner_changes_nothing` |
