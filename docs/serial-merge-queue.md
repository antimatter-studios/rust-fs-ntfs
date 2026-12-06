# Serial merges for stacked NTFS changes

The owner-approved serial exception recorded in [#1403][infra] applies
to NTFS. Queue one PR at a time. Wait for it to land, fetch main, then
recheck the next layer against main before queueing it. Use the merge
queue and retain the required `ci-ok` on a real `merge_group` run.
The shared stack policy lives in rust-fs-core and changes to it need
review there.

On November 13, 2026, #1328 merged at 16:19:01 UTC and GitHub force-pushed
#1329–#1335 within seconds. After #1330 merged at 22:40:41, GitHub changed
#1331's base automatically and force-pushed all eleven remaining heads
at 22:40:48. Each rewritten head restarted about 30 checks, consuming
about two hours of runner-bound pipeline time per layer. GitHub removed
#1331 from the queue with `invalid_merge_commit` at 21:29, 21:39, 21:49
and 21:59 while its base was still in flight. Preserve the old and new
SHAs, timeline entries and run links when recording another incident.
[#1369][rewrites]

## Verify the squash before replay

Record the old lower base and both PR heads before the merge. After
fetching, read the current upper PR head and base on GitHub in case it
already rewrote them. Keep the captured refs until the new head is
verified. For an exact squash with the same base, run:

```sh
bash scripts/verify-squash-ancestry.sh OLD_BASE LOWER_HEAD UPPER_HEAD SQUASH origin/main
```

The check requires the squash on main, the captured lower head in the
upper history, the original base as the squash's sole parent, and
identical lower and squash trees. A changed base or tree needs manual
review of the integrated diff and the upper range.

For a linear upper range that still needs replay, use a scratch worktree
at the captured upper head and run `git rebase --onto origin/main LOWER_HEAD`
with the captured SHA. Compare the old and new ranges with
`git range-diff LOWER_HEAD..UPPER_HEAD origin/main..HEAD` after substituting
the captured SHAs. Check the resulting diff before updating the branch
with a lease against the last observed remote head. A merge within the
upper range needs manual review before replay.

For queue diagnosis save `git merge-tree --write-tree` output and exit
status against fetched main and, for an incident with a queued
predecessor, its recorded head. Record the exact input SHAs. A clean
local tree can coexist with a GitHub queue rejection, as the source
receipts for #1022 show. Record the actual merge-group run separately
from local tree evidence. [#1403 source receipts][receipts]

[infra]: https://github.com/antimatter-studios/rust-fs-ntfs/issues/1403
[rewrites]: https://github.com/antimatter-studios/rust-fs-ntfs/issues/1369
[receipts]: https://github.com/antimatter-studios/rust-fs-ntfs/issues/1403#issuecomment-7065253865
