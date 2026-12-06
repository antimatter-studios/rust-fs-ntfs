# Working in rust-fs-ntfs (agent guide)

Pure-Rust NTFS driver exposing a C ABI, validated against Windows `chkdsk` as
the oracle. This file is the fast path for an agent picking up work here, so
the workflow does not have to be re-derived each time. It points at the
existing docs rather than duplicating them:

- **README** → `## Test contract`, `## Building`, `## What works` / `## What doesn't work`.
- **docs/multi-agent-test-protocol.md** → running several agents at once.
- **`.claude/skills/windows-test-skill/`** → the 42-scenario matrix discipline,
  the tiered gates, and the `matrix-results.json` seal.

The section between the BEGIN/END markers below is **shared, byte-identical,
with every repository in this family**. Do not edit it here: change the
canonical copy and propagate it, or `chore lint` will fail. Everything after
the END marker is specific to this repository.

<!-- BEGIN SHARED BLOCK: agent-core v11 sha256:11b06c3263f4733b9377a2c41afc50619d85679c0e4144cf21c4210744dc113e -->
## Claiming work

Several agents work these repositories at the same time. Before you start on
an issue, claim it, so nobody else spends a session on what you are already
doing. The lock is a **GitHub label**, because labels are shared state that
every agent can read and change without posting comments into the thread.

**Before starting.** Check, claim, then read back:

```sh
gh issue view <N> --json labels                      # holds `claimed`? pick another
gh issue edit <N> --add-label claimed --add-label claim/<session>
gh issue view <N> --json labels                      # read back and confirm
```

`<session>` is your session name — `agent-<random4>-<isodate>`, e.g.
`agent-3f7c-2026-09-22`. Create the `claim/<session>` label if it does not
exist.

**Resolving a race.** Adding a label is not compare-and-swap: two agents can
both add `claimed` and both believe they won. That is what the read-back is
for. If it shows more than one `claim/*` label, the **lexically lowest**
session keeps the issue; every other agent removes its own `claim/*` label and
picks different work. Each racer computes the same answer independently, so no
further coordination is needed.

**When you finish or stop.** Remove both labels — on merge, or the moment you
abandon the work:

```sh
gh issue edit <N> --remove-label claimed --remove-label claim/<session>
```

Delete your `claim/<session>` label from the repository at the end of your
session so they do not accumulate.

**Reclaiming a stale claim.** An agent that dies holding a claim would block an
issue forever. If `claimed` was applied more than 12 hours ago and the holder's
branch has no commits since, any agent may take it: remove the stale `claim/*`,
add your own, and say so in the issue.

**This is a convention, not a fence.** Nothing enforces it. An agent that
ignores it duplicates work; it cannot corrupt anything. Honour it anyway.

## Findings become issues before a tracking issue closes

A review, an investigation, or the work under an umbrella issue turns up
things beyond what it set out to do. File each finding as its own issue --
what was seen, where, and what would show it fixed -- and cite it in the
tracking issue **before** that issue closes. A finding left in a comment, a
pull request description or a transcript is lost when the issue that held
it closes; an open issue is where the next agent looks.

## Work in a worktree

Every working copy is a **git worktree** of an existing checkout, made with
`git worktree add`. Never `git clone` a second, unlinked copy — not for a
branch, a PR, a review, or a sibling you need at another ref:

```sh
git -C <checkout> fetch origin
git -C <checkout> worktree add <path> -b <type>/<name> origin/main   # new work
git -C <checkout> worktree add --detach <path> <tag>                 # a sibling at a pinned ref
git -C <checkout> worktree remove <path>                             # when done
```

A worktree shares the checkout's objects and remotes, and `git worktree list`
shows it to every agent on the machine, so nobody else mistakes it for
abandoned work or loses track of it. An unlinked clone copies all the history
again, is invisible to that list, and gets left behind in `/tmp` long after the
work that made it is merged. Remove your worktree when you finish.

## Skills to use

- **`dev-loop`** — the required loop for any non-trivial change: baseline the
  full suite → change → re-run (no baseline test may regress) → enhance tests →
  vet. Always run it.
- **`commit`** / **`pr`** — for grouping commits and opening pull requests.

Each repository names any further skills of its own below.

## A bug fix starts with a red

**Prove it is broken first** — a failing test — *then* fix it, *then* prove
that same test is green, *then* confirm the full baseline still passes. Never
write the fix before you have a red. A fix with no failing test to its name is
a claim, not a result. The test stays, and guards against the bug returning.

**The pattern never changes. Only where you prove it does.** Prove the red and
the green in CI, or in the test harness on a local machine when your
instructions allow it. It is the same test harness and the same tests. Running
them locally saves pipeline runs when the machine has more power than the CI
runners. Without such an instruction, use CI.

- Red and green in the harness: push the test and the fix as one commit, and
  quote the failing output in the pull request, naming the commit it ran on.
- Red and green in CI: push the test alone, let that run finish, then push the
  fix to the same branch with the test untouched, and link the run in the pull
  request.
- Either way, red and green belong to one pull request on one branch. Never
  put a fix in a second pull request, stacked or not.
- A red that fails for another reason proves nothing. Read it.

## Nothing skips

A test that cannot run **fails**, naming the task that would provide what it
needed. Never add an early return for a missing fixture, tool or VM: a skipped
test reads exactly like a passing one, and a suite that quietly declines to run
is indistinguishable from a suite that passes.

Where a tier reports skips or ignored tests, that is a gate, not a note.

## Validate against something that is not us

A driver's own readers share its interpretation of the format, so they cannot
catch a misreading: the mistake is baked into the fixture *and* the parser, and
they agree with each other while disagreeing with every real filesystem. Unit
tests over self-built fixtures prove self-consistency, not correctness.

Every structure that is parsed or written gets a cross-validation test against
an **independent oracle** — the platform's own tools, a real kernel, or a third
implementation — before it is considered done. Each repository names its
oracles below.

## Checks that guard data are never weakened

These drivers read and write real disks, and an application mounts them on
people's machines. A checker that wrongly calls a damaged volume clean, or a
test loosened until it passes, hides a defect that can destroy data nobody can
get back. So, for every agent and every contributor:

- **Never skip, disable, relax, quiet or retarget a test, gate, checker,
  floor, budget or pass/fail rule to make a run go green.** That includes
  turning a failure into a warning, narrowing what a gate accepts, dropping a
  case, lowering an executed-case floor, and raising a budget to hide a
  regression. A budget may be raised only for a run that passed everything,
  with the measurement written beside the row.
- **Never add a baseline line, expected-failure entry or ignore to make a
  disagreement disappear** unless there is an issue for it *and* evidence of
  which side is correct. "Probably harmless" is not evidence.
- **When the driver and an independent oracle disagree,** work out from the
  on-disk format and the oracle's own behaviour which side is right. If the
  driver is wrong, fix the driver: the failing test first, then the fix, the
  test untouched. If the oracle is wrong or the difference is correct, say why
  with evidence in the issue.
- **If you cannot tell which side is right, stop and report it as blocked**
  with what you tried. A blocked item is a good result; a convenient guess is
  not.
- **Changing what a gate accepts is the owner's decision,** never an
  agent's. Propose it in an issue with the numbers and leave it open.
- A change that touches a gate, a floor, a budget or a baseline says so
  plainly in its pull request, and names which of these it is.

## Output is budgeted

Test tiers run through `scripts/tier.sh`, which runs the suite **quietly**: the
whole run goes to `tmp/logs/<tier>.log`, a pass prints one verdict line naming
that log, and a failure prints the verdict, the command's status and the log's
path — `--tail N`, or `OUTPUT_BUDGET_FAIL_TAIL=N`, prints the tail for whoever
is watching. **Read the log**: a failing tier names it and does not recite it.
CI keeps the logs as an artifact, so the detail is always retrievable.

The budget caps the log, not merely what is shown, and every number in the
table was measured. A passing run that exceeds its budget by up to 10% warns.
A passing run that exceeds its budget by more than 10% **fails**.

The reader who pays most for a noisy suite is an agent that re-reads its whole
transcript on every step, and so pays for one loud run many times over. If a
tier legitimately grows, raise its row **with the measurement that justifies
it**. Do not silence output to fit, and do not route around `tier.sh`.

## Commits and branches

- Branches are `<type>/<name>`, matching the commit type: `fix/`, `feat/`,
  `ci/`, `docs/`, `chore/`, `test/`.
- A commit is a subject plus flat one-sentence bullets. Subjects are
  declarative, not imperative: "the run-end bound is checked", not "check the
  run-end bound".
- **No AI attribution and no co-author trailers**, in commits or in pull
  request descriptions.
- `main` takes **squash merges only**.
- **Bring a branch up to date before every push.** `git fetch origin`, and
  if its base has moved -- the layer below it in the stack, or `main` at the
  bottom -- rebase onto the base first, resolving any conflicts then, while
  they are small. Synced first, the run
  tests the branch close to how it will land. And a branch synced at every
  push never goes stale: each sync takes in only what landed since the last
  one, so conflicts stay few and small. Sync when you are pushing anyway; a
  push made only to bring a branch up to date buys a whole CI run and
  nothing else.
- **`main` merges through a merge queue.** A stack whose pull requests'
  own CI is green goes into the queue: `gh stack merge <stack> --yes` adds
  every layer up to the one named. Never queue a stacked pull request with
  the REST `merge-async` call: it answers "enqueued" and queues nothing. The
  queue tests each group on a temporary branch, `main` plus the queued pull
  requests in order, and squash-merges each one only when that run is green,
  so what lands is exactly the tree CI ran. That run is what "branches must be up to
  date" used to buy, at one run per group instead of one per pull request per
  merge: never update a branch only so that it can merge. Every workflow
  that gates `main` triggers on `merge_group`, or the queue never sees its
  result and nothing merges.

## One stack per repository

Every repository lands its pull requests as one stack, whether or not they
touch the same files. Conflicts are then paid for once, when a pull request
joins the stack, instead of again in the merge queue after every merge.

- **A new pull request goes on the top.** Ask
  `../rust-fs-core/scripts/stack-base.sh` (run in place; in rust-fs-core
  itself, `scripts/stack-base.sh`): it prints the head branch of the top of
  the stack, or `main` when nothing is open. Rebase onto that branch, resolve
  every conflict locally while you do, and build and lint the result before
  you push. A merge that is clean on your machine is clean in CI, so a
  conflict that reaches the queue means the base was stale or the technique
  was wrong. Then link the pull request into the stack: `gh stack link
  <stack> <pull request>`.
- **One squashed commit per layer.** Squash the branch to one commit on the
  layer below before it joins, so the layers above replay without resolving
  anything again.
- **The queue still tests every layer.** It runs the full pipeline on `main`
  plus each layer and the layers below it, and squash-merges each layer as
  its own commit, so nothing lands untested and `main` stays bisectable.
- **A red layer stops the stack.** Fix it in place, on its own branch, then
  replay every layer above it with `git rebase --update-refs` and push them
  together. Do not move a red layer to the top: the layers above were
  resolved against it. Take a layer out only when its fix cannot come soon,
  and say so on its pull request.
- **Never delete a branch a pull request is based on.** Deleting it closes
  every pull request above it, and none can be reopened while it is gone.

## Changelog entries are fragments

A pull request never edits `CHANGELOG.md`. It adds one file under
`changelog.d/`, named for its branch (`fix/run-end-bound` writes
`changelog.d/fix-run-end-bound.md`), holding one or more `### Added`,
`### Changed`, `### Fixed` (or any other) headings, each over `- ` entries.
Pull requests open at the same time then never conflict over the top of one
file. A change no consumer would notice -- tests, CI, documentation -- adds
no fragment.

A release gathers them: `../rust-fs-core/scripts/changelog-gather.sh
VERSION` writes every fragment into a dated `## [VERSION]` section of
`CHANGELOG.md` and deletes the fragments, in the release commit. An entry is
a fragment until it ships and a line of `CHANGELOG.md` after, never both.
`chore lint` runs `changelog-check.sh`: every fragment is well formed, and
`CHANGELOG.md` holds no unreleased entries of its own.

## Project rules

- **No GPL/LGPL/AGPL dependencies.** Permissive only (MIT/BSD/Apache).
  Shelling out to a copyleft CLI as a *test oracle* is fine — linking or
  copying it is not.
- **Each of these is a standalone project.** Never mention a consuming
  application in the README, the source, or CLI help.
<!-- END SHARED BLOCK: agent-core v11 -->
## Source material and format evidence

- Check a source's license from its metadata or license file **before opening
  external implementation code or headers**. Do not inspect GPL, LGPL or AGPL
  implementation source, including through search snippets, browser pages,
  raw URLs, command-line downloads or local file reads. If the license is
  uncertain, use published format documentation or a Windows experiment.
- A citation must describe the exact structure and field being implemented.
  Windows API buffers and on-disk records are different evidence. Where
  published documentation does not cover a field, compare its bytes with a
  Windows-generated fixture and retain the experiment as an oracle test.
  Do not substitute a plausible citation for a verified one.
- Executing and naming a copyleft CLI as a subprocess test oracle is allowed
  by the shared rule above. This does not permit linking it or copying its
  implementation into the crate.
- Generate new disk fixtures on demand. Do not commit disk images, formatter
  executable boot code or unexplained binary tables. A proposed binary asset
  needs a documented generator and a reviewed redistribution basis.
- Run `chore check:sources` before committing. Its regression tests also run
  in the existing scripts tier. The guard rejects known implementation-source
  links and unsupported historical source guarantees; it cannot determine the
  license of every URL or enforce what an external tool opens. License
  preflight remains required, alongside CI's dependency allowlist check.

## Skills specific to this repository

- **`windows-test-skill`** — the 42-scenario Windows matrix: tiered gates
  (`cargo test` → smoke matrix → full matrix), the `matrix-results.json` seal,
  and the staging-branch integration workflow. Read it before any work that
  changes what is written to a volume.

## Keep the features page current

`docs/features.md` lists every feature with its state, the release it
shipped in, its tracking issue and the test that checks it. **A pull
request that adds, fixes, refuses or removes behaviour records its row in
the same pull request** -- as a fragment, never as an edit to the page. A
finding that leaves something unsupported gets a row too, naming its
issue.

A pull request adds one file under `features.d/`, named for its branch
like its changelog fragment (`fix/run-end-bound` writes
`features.d/fix-run-end-bound.md`), holding one or more `## Section`
headings of the page, each over rows in that section's columns, with the
PR number under **Since** (`Unreleased (#N)`). A row whose first cell, the
Feature, matches an existing row replaces it in place; a new one is
appended to the section. `remove: KEY` deletes a row and `rename: KEY`
followed by a row replaces it under a new key, both by the exact Feature
text. One fragment writes a row: to change a row another unreleased
fragment writes, edit that fragment. Pull requests open at the same time
then never conflict over neighbouring rows of one table.

A release applies them: `../rust-fs-core/scripts/features-gather.sh
VERSION` writes every fragment into the page, turns every `Unreleased`
into the version, and deletes the fragments, in the release commit.
`chore lint` runs `features-check.sh`: every fragment applies to the page,
and the page holds no `Unreleased` row of its own. The convention is
rust-fs-core's `docs/features-fragments.md`.

## Running tests

The tasks are the interface; CI runs exactly these:

```sh
chore siblings          # ../rust-fs-core and both harnesses at their pinned tags
chore siblings:check    # report drift, change nothing
chore lint              # fmt + clippy, exactly as CI runs them
chore test:unit         # unit tests (src/), test-opt
chore test:unit:debug   # unit tests, debug, overflow checks armed
chore test:mkfs         # the two fixture-free integration files
chore test:suite        # every unit and integration test, test-opt
chore test:kernel       # Linux's ntfs3 reads what we wrote, and we read what it wrote (Linux VM)
chore test              # every tier CI runs, quietly
chore test:scripts      # the shell tests (tests/scripts/*.sh)
chore test:ignored      # the #[ignore]d tests: known defects, run so a fix cannot go unnoticed
chore matrix:check      # lint test-matrix.json against the harness config (no VM)
chore matrix -- smoke   # matrix scenarios on the Windows VM
```

`chore test:scripts` needs Python 3.11 or newer first on `PATH` (for
`tomllib`), PyYAML and PowerShell (`pwsh`). A guard that lacks one fails and
names it; none skips. `README.md` gives the Mac commands.

## The oracle here is Windows chkdsk

Our own readers cannot prove the bytes we wrote are right, so a real Windows
`chkdsk` grades them across the 42-scenario matrix. Anything that changes what
is written to a volume must pass it before it lands: `validate rust-ntfs format
(Windows chkdsk)` is a required check on `main`.

Docs-only and CI-only changes report `skipping` for that context rather than
failing, which is why they can merge without a VM run.

### Linux's ntfs3, in the Linux harness VM

`chore test:kernel` (#486) mounts what this crate wrote with the Linux
kernel's own ntfs3 driver, a third implementation beside Windows and ntfs-3g,
and compares every path, size and SHA-256. It also has ntfs3 write a tree that
this crate must read back byte for byte. It runs in the `fs-linux-test-harness`
VM, never on the host; the harness's tasks are `chore linux:*`, because `vm:*`
is the Windows VM's. CI runs it on an x86_64 runner, the only kind with KVM.

ntfs3 grades whether a volume READS BACK, not whether every record is intact.
Read-only, it read straight through a file record whose update-sequence check
was broken, a torn `$MFT` record 0 and a garbage `$LogFile`, logging nothing,
where ntfs-3g and this crate refuse the record. A dirty volume is the case
found to make it log. Integrity is `check_io`'s and chkdsk's to grade.

## How the budget is wired here

`scripts/tier.sh` owns the table of tiers and their measured budgets. The
wrapper doing the work belongs to `rust-fs-core`: `tier.sh` asks cargo where
the resolved `rust-fs-core` package is, checks that its
`scripts/output-budget.sh` answers `--version` with
`rust-fs-core-output-budget 1`, and copies it into `tmp/` for the run.
**Never copy that wrapper into this repository.**

It used to be a separate `scripts/resolve-output-budget.sh` pinning the
script's SHA-256. The digest is gone on purpose: pinned in every consumer, it
meant a comment added in core broke each of them until the digest was chased,
which is the lockstep one canonical copy exists to remove.

Three exit statuses are worth knowing apart:

- **65** — the run passed but printed more than its budget.
- **66** — a test printed `SKIP:` and was counted as passing.
- anything else — the suite's own status, passed straight through.

`OUTPUT_BUDGET_VERBOSE=1` streams the run as well as logging it, and does not
lift the budget. It was `FWTH_VERBOSE` while the wrapper was the Windows
harness's; the old name is not read, and setting it does nothing.

A **failing** tier is quiet too, from core v0.2.13: the verdict, the exit
status and the log's path. `--tail N`, or `OUTPUT_BUDGET_FAIL_TAIL=N`, prints
the tail for whoever is watching.

## What gates a merge
See [Serial merges for stacked NTFS changes](docs/serial-merge-queue.md)
for the repository-specific queue and squash procedure.

Five required contexts on `main`: the full test suite, `test-macos-latest`,
`test-ubuntu-latest`, `test-ubuntu-24.04-arm`, and the Windows chkdsk
validation. Protection is declared in `.github-guard` and read **from the
server copy of the default branch**, never from the working tree — which is
what stops a branch checkout from unprotecting `main`.

`scripts/agents-core-check.sh` verifies the shared block above is intact.
