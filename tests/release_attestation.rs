//! The release workflow attests the crate it publishes.
//!
//! A version on crates.io says nothing about where it was built: anyone
//! holding a publish token could have uploaded it from their own machine.
//! `release.yml` therefore packages the crate, publishes it, checks that
//! the file it packaged is byte-for-byte the one crates.io serves, and
//! signs a build-provenance attestation over that file with the
//! workflow's own identity. Anyone can then check a crates.io download
//! with
//!
//! ```text
//! gh attestation verify <crate> --repo <owner>/<repo> \
//!     --signer-workflow <owner>/<repo>/.github/workflows/release.yml
//! ```
//!
//! Nothing else notices if that step goes. The workflow runs only on a
//! version tag, and a release without an attestation publishes exactly as
//! green as one with it; the gap would surface the first time someone
//! tried to verify a download, long after the version was taken. This
//! file makes the loss loud on the pull request that causes it.
//!
//! It also keeps the privileges where they are needed. The attesting job
//! must be able to mint an OIDC token and write an attestation; no other
//! job, and not the workflow as a whole, may hold any grant that would
//! let it sign one.
//!
//! The command-line tools' tarballs are packaged, attested and attached
//! by rust-fs-core's reusable release-cli workflow, which this one calls
//! at a pinned commit; no copy of it is kept here, and the calling job
//! holds its grants for that reason (tests/scripts/release-cli-from-core.sh).
//!
//! The workflow is PARSED rather than scanned, so a step name, a comment
//! or a quoted string cannot satisfy a check meant for a real step.

use saphyr::{LoadableYamlNode, Yaml};
use std::path::Path;

const WORKFLOW: &str = ".github/workflows/release.yml";

/// The action that signs the attestation, up to its `@`.
const ATTEST: &str = "actions/attest-build-provenance@";

/// The grants that let a job sign an attestation, each at `write`. Only
/// the job that publishes may hold any of them.
const PRIVILEGES: &[&str] = &["id-token", "attestations", "contents"];

/// The grants the attesting job itself needs, each at `write`: an OIDC
/// token to sign with, the attestation store, and the release to attach
/// the crate to.
const NEEDED: &[&str] = &["id-token", "attestations", "contents"];

/// The reusable workflow that packages, attests and attaches the
/// command-line tarballs, up to its `@`. rust-fs-core holds the one copy
/// (#428); this repository only calls it.
const CORE_RELEASE_CLI: &str = "antimatter-studios/rust-fs-core/.github/workflows/release-cli.yml@";

fn load(yaml: &str) -> Yaml<'static> {
    let mut docs = Yaml::load_from_str(yaml).expect("the workflow parses as YAML");
    assert_eq!(docs.len(), 1, "one YAML document");
    docs.remove(0)
}

fn workflow() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(WORKFLOW);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {WORKFLOW}: {e}"))
}

/// The lines of a `run:` script that are commands, not comments.
fn commands(step: &Yaml) -> Vec<String> {
    let Some(run) = step.as_mapping_get("run").and_then(Yaml::as_str) else {
        return Vec::new();
    };
    run.replace("\\\n", " ")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

/// The commands in a step that start with `program`, so an `echo` or
/// a string mentioning it does not count.
fn invocations(step: &Yaml, program: &str) -> Vec<String> {
    commands(step)
        .into_iter()
        .filter(|c| c.starts_with(program))
        .collect()
}

fn runs(step: &Yaml, program: &str) -> bool {
    !invocations(step, program).is_empty()
}

/// Whether `step` compares the packaged `.crate`'s SHA-256 with the
/// checksum crates.io records for this version, and fails when they
/// differ, so what it hands on is provably the published file. Core's
/// shared script is the one copy.
fn compares_with_crates_io(step: &Yaml) -> bool {
    !invocations(
        step,
        "bash ../rust-fs-core/scripts/crate-is-on-crates-io.sh",
    )
    .is_empty()
}

/// Every grant in `permissions` that is `write`, by name. `write-all`
/// grants every one.
fn write_grants(permissions: Option<&Yaml>) -> Vec<String> {
    let Some(permissions) = permissions else {
        return Vec::new();
    };
    if permissions.as_str() == Some("write-all") {
        return PRIVILEGES.iter().map(|g| (*g).to_owned()).collect();
    }
    let Some(map) = permissions.as_mapping() else {
        return Vec::new();
    };
    map.iter()
        .filter(|(_, v)| v.as_str() == Some("write"))
        .filter_map(|(k, _)| k.as_str().map(str::to_owned))
        .filter(|k| PRIVILEGES.contains(&k.as_str()))
        .collect()
}

fn is_full_sha(pin: &str) -> bool {
    pin.len() == 40
        && pin
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Everything wrong with how `yaml` attests what it publishes; empty
/// when nothing is.
fn attestation_gaps(yaml: &str) -> Vec<String> {
    let doc = load(yaml);
    let mut gaps = Vec::new();
    for grant in write_grants(doc.as_mapping_get("permissions")) {
        gaps.push(format!(
            "the workflow-level permissions grant {grant}: write to every job"
        ));
    }
    let jobs = doc
        .as_mapping_get("jobs")
        .and_then(Yaml::as_mapping)
        .expect("the workflow has jobs");
    let mut attesting = 0;
    for (name, job) in jobs {
        let name = name.as_str().unwrap_or("?");
        let steps: Vec<&Yaml> = job
            .as_mapping_get("steps")
            .and_then(Yaml::as_sequence)
            .map(|s| s.iter().collect())
            .unwrap_or_default();
        let granted = write_grants(job.as_mapping_get("permissions"));
        let attest_at = steps.iter().position(|s| {
            s.as_mapping_get("uses")
                .and_then(Yaml::as_str)
                .is_some_and(|u| u.starts_with(ATTEST))
        });
        let Some(at) = attest_at else {
            // Core's release-cli workflow attests the tarballs inside the
            // job it runs, so the calling job holds the grants it passes
            // on; release-cli-from-core.sh holds that call to its own
            // rules.
            if job
                .as_mapping_get("uses")
                .and_then(Yaml::as_str)
                .is_some_and(|u| u.starts_with(CORE_RELEASE_CLI))
            {
                continue;
            }
            for grant in granted {
                gaps.push(format!(
                    "job {name} attests nothing but holds {grant}: write"
                ));
            }
            continue;
        };
        attesting += 1;
        let step = steps[at];
        let uses = step
            .as_mapping_get("uses")
            .and_then(Yaml::as_str)
            .unwrap_or("");
        let pin = &uses[ATTEST.len()..];
        if !is_full_sha(pin) {
            gaps.push(format!(
                "job {name} uses {uses}, which a moved tag can redirect; pin a full commit SHA"
            ));
        }
        let subject = step
            .as_mapping_get("with")
            .and_then(|w| w.as_mapping_get("subject-path"))
            .and_then(Yaml::as_str)
            .unwrap_or("");
        if !subject.contains(".crate") {
            gaps.push(format!(
                "job {name} attests {subject:?}, not the packaged .crate"
            ));
        }
        let package_at = steps.iter().position(|s| runs(s, "cargo package"));
        let Some(package_at) = package_at else {
            gaps.push(format!("job {name} attests with no `cargo package` at all"));
            continue;
        };
        if package_at > at {
            gaps.push(format!("job {name} attests before any `cargo package`"));
        }
        let Some(publish_at) = steps.iter().position(|s| runs(s, "cargo publish")) else {
            gaps.push(format!("job {name} attests but publishes nothing"));
            continue;
        };
        if publish_at > at {
            gaps.push(format!(
                "job {name} attests before `cargo publish`, so what it signs is not \
                 known to be what was published"
            ));
        }
        // The comparison is what makes the attestation speak for the
        // crates.io download rather than for a file on this runner: it has
        // to come after the publish (there is nothing to compare before
        // it) and before the attestation.
        let compare_at = steps.iter().position(|s| compares_with_crates_io(s));
        match compare_at {
            None => gaps.push(format!(
                "job {name} attests the .crate without comparing it with the checksum \
                 crates.io records, so the attestation speaks for a file on the runner"
            )),
            Some(compare_at) if compare_at < publish_at => gaps.push(format!(
                "job {name} compares the .crate with crates.io before `cargo publish`, \
                 so the comparison could pass on a file nothing published"
            )),
            Some(compare_at) if compare_at > at => gaps.push(format!(
                "job {name} attests before the .crate is compared with crates.io, so \
                 what it signs is not known to be the published file"
            )),
            Some(_) => {}
        }
        if !steps[at + 1..].iter().any(|s| {
            invocations(s, "gh release upload")
                .iter()
                .any(|c| c.contains(".crate"))
        }) {
            gaps.push(format!(
                "job {name} does not attach the attested .crate to the GitHub release"
            ));
        }
        for grant in NEEDED {
            if !granted.iter().any(|g| g == grant) {
                gaps.push(format!("job {name} attests without {grant}: write"));
            }
        }
    }
    if attesting == 0 {
        gaps.push(format!("no job in the workflow uses {ATTEST}<sha>"));
    }
    gaps
}

#[test]
fn the_release_workflow_attests_the_crate_it_publishes() {
    let gaps = attestation_gaps(&workflow());
    assert!(
        gaps.is_empty(),
        "{WORKFLOW} must attest the .crate it publishes, from the one job that \
         publishes it, with only that job privileged, and only after the file is \
         compared with the checksum crates.io records: {gaps:#?}"
    );
}

/// A comparison step as the workflow must have one: core's shared script
/// compares the packaged `.crate`'s SHA-256 with the checksum crates.io
/// records, failing when they differ.
const COMPARE: &str = "      - run: bash ../rust-fs-core/scripts/crate-is-on-crates-io.sh";

/// A `cargo publish` step, for moving it around the pipeline.
const PUBLISH: &str = "      - run: cargo publish";

/// A workflow that does everything `WORKFLOW` must: one job that packages,
/// publishes, compares and attests the `.crate`. Each case below breaks
/// exactly one of those, so a refusal has something to point at.
fn sound(sha: &str) -> String {
    let mut lines: Vec<String> = [
        "permissions:",
        "  contents: read",
        "jobs:",
        "  test:",
        "    steps:",
        "      - run: cargo test",
        "  publish:",
        "    permissions:",
        "      id-token: write",
        "      attestations: write",
        "      contents: write",
        "    steps:",
        "      - run: cargo package --no-verify",
        PUBLISH,
        COMPARE,
    ]
    .iter()
    .map(|line| (*line).to_owned())
    .collect();
    lines.push(format!("      - uses: {ATTEST}{sha} # v4.2.2"));
    lines.extend(
        [
            "        with:",
            "          subject-path: target/package/*.crate",
            "      - run: gh release upload v1.2.3 target/package/*.crate --clobber",
        ]
        .iter()
        .map(|line| (*line).to_owned()),
    );
    let mut yaml = lines.join("\n");
    yaml.push('\n');
    yaml
}

/// The reader answers for the inputs it is meant to catch, and not for
/// the ones it is not.
#[test]
fn the_reader_discriminates() {
    let sha = "0123456789abcdef0123456789abcdef01234567";
    let good = sound(sha);
    assert_eq!(attestation_gaps(&good), Vec::<String>::new(), "{good}");

    let expect = |yaml: &str, want: &str| {
        let gaps = attestation_gaps(yaml);
        assert!(
            gaps.iter().any(|g| g.contains(want)),
            "expected a gap mentioning {want:?}, got {gaps:#?} for\n{yaml}"
        );
    };
    let attest_step = format!(
        "      - uses: {ATTEST}{sha} # v4.2.2\n        with:\n          \
         subject-path: target/package/*.crate\n"
    );
    // The step gone entirely, or only named in a comment.
    expect(
        &good.replace(
            &attest_step,
            "      # uses: actions/attest-build-provenance\n",
        ),
        "no job in the workflow uses",
    );
    // Pinned to a tag.
    expect(&good.replace(sha, "v4.2.2"), "pin a full commit SHA");
    // Each needed grant dropped in turn.
    for grant in NEEDED {
        expect(
            &good.replace(&format!("      {grant}: write\n"), ""),
            &format!("attests without {grant}: write"),
        );
    }
    // A grant hoisted to the whole workflow.
    expect(
        &good.replace(
            "permissions:\n  contents: read",
            "permissions:\n  id-token: write",
        ),
        "workflow-level permissions grant id-token",
    );
    expect(
        &good.replace("permissions:\n  contents: read", "permissions: write-all"),
        "workflow-level permissions grant attestations",
    );
    // The call to core's release-cli holds the grants it passes on; any
    // other called workflow holding one is still refused.
    let cli = format!(
        "{good}  cli:\n    needs: [test, publish]\n    permissions:\n      \
         contents: write\n      id-token: write\n      attestations: write\n    \
         uses: {CORE_RELEASE_CLI}{sha}\n"
    );
    assert_eq!(attestation_gaps(&cli), Vec::<String>::new(), "{cli}");
    expect(
        &cli.replace(CORE_RELEASE_CLI, "someone/else/.github/workflows/x.yml@"),
        "job cli attests nothing but holds",
    );
    // A job that attests nothing, holding a grant.
    expect(
        &good.replace(
            "  test:\n    steps:",
            "  test:\n    permissions:\n      id-token: write\n    steps:",
        ),
        "job test attests nothing but holds id-token: write",
    );
    // Signing before publishing.
    let mut late = good.replace(&format!("{PUBLISH}\n"), "");
    late.push_str(&format!("{PUBLISH}\n"));
    expect(&late, "attests before `cargo publish`");
    // Packaging only named in a comment, so nothing was packaged.
    expect(
        &good.replace(
            "      - run: cargo package --no-verify",
            "      - run: echo '# cargo package'",
        ),
        "attests with no `cargo package` at all",
    );
    // Something other than the crate.
    expect(
        &good.replace(
            "subject-path: target/package/*.crate",
            "subject-path: Cargo.toml",
        ),
        "not the packaged .crate",
    );
    // The crate attested but never attached to the release.
    expect(
        &good.replace(
            "      - run: gh release upload v1.2.3 target/package/*.crate --clobber\n",
            "",
        ),
        "does not attach the attested .crate",
    );
    // Attested on trust: the comparison gone, or moved after the step.
    expect(
        &good.replace(&format!("{COMPARE}\n"), ""),
        "without comparing it with the checksum crates.io records",
    );
    let mut late_compare = good.replace(&format!("{COMPARE}\n"), "");
    late_compare.push_str(&format!("{COMPARE}\n"));
    expect(
        &late_compare,
        "attests before the .crate is compared with crates.io",
    );
    // Compared before the publish, so the check could pass on a file
    // nothing published.
    expect(
        &good.replace(PUBLISH, &format!("{COMPARE}\n{PUBLISH}")),
        "compares the .crate with crates.io before `cargo publish`",
    );
}
