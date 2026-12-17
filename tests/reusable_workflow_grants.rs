//! A job that calls one of this repository's workflows grants it everything
//! it asks for.
//!
//! A reusable workflow can never hold more than the job calling it grants:
//! if any of its jobs, or its own top level, asks for a permission the
//! caller does not hold at that level or higher, GitHub refuses the whole
//! run at startup, before a single job is scheduled (#1653). Nothing on a
//! pull request runs `release.yml`, so a grant added to `ci.yml` -- as
//! `actions: read` was in #1545 -- ships green and surfaces only when the
//! next version tag's release never starts. This file makes it fail on the
//! pull request that causes it.
//!
//! Both workflows are PARSED, as in release_attestation.rs, so a comment or
//! a quoted string cannot satisfy the check.

use saphyr::{LoadableYamlNode, Yaml};
use std::path::Path;

const WORKFLOWS: &str = ".github/workflows";

/// The prefix of a `uses:` that calls a workflow in this repository.
const LOCAL: &str = "./.github/workflows/";

fn load(yaml: &str) -> Yaml<'static> {
    let mut docs = Yaml::load_from_str(yaml).expect("the workflow parses as YAML");
    assert_eq!(docs.len(), 1, "one YAML document");
    docs.remove(0)
}

fn level(value: &str) -> u8 {
    match value {
        "write" => 2,
        "read" => 1,
        _ => 0,
    }
}

/// One `permissions:` value as (scope, level) pairs. `read-all` and
/// `write-all` are returned as the scope `*`.
fn grants(permissions: &Yaml) -> Vec<(String, u8)> {
    match permissions.as_str() {
        Some("read-all") => return vec![("*".into(), 1)],
        Some("write-all") => return vec![("*".into(), 2)],
        Some(_) => return Vec::new(),
        None => {}
    }
    let Some(map) = permissions.as_mapping() else {
        return Vec::new();
    };
    map.iter()
        .filter_map(|(k, v)| Some((k.as_str()?.to_owned(), level(v.as_str()?))))
        .collect()
}

/// The level at which `held` grants `scope`.
fn held_at(held: &[(String, u8)], scope: &str) -> u8 {
    held.iter()
        .filter(|(s, _)| s == scope || s == "*")
        .map(|(_, l)| *l)
        .max()
        .unwrap_or(0)
}

/// Every permission `callee` asks for, at its top level or in any job.
fn requested(callee: &Yaml) -> Vec<(String, String, u8)> {
    let mut out = Vec::new();
    if let Some(p) = callee.as_mapping_get("permissions") {
        for (scope, l) in grants(p) {
            out.push(("the workflow".into(), scope, l));
        }
    }
    if let Some(jobs) = callee.as_mapping_get("jobs").and_then(Yaml::as_mapping) {
        for (name, job) in jobs {
            let name = format!("job {}", name.as_str().unwrap_or("?"));
            if let Some(p) = job.as_mapping_get("permissions") {
                for (scope, l) in grants(p) {
                    out.push((name.clone(), scope, l));
                }
            }
        }
    }
    out
}

/// Every permission a job of `caller` that calls a local workflow fails to
/// grant it. `read` returns a called workflow's text by its file name.
fn grant_gaps(caller_name: &str, caller: &str, read: &dyn Fn(&str) -> String) -> Vec<String> {
    let doc = load(caller);
    let top = doc.as_mapping_get("permissions");
    let mut gaps = Vec::new();
    let Some(jobs) = doc.as_mapping_get("jobs").and_then(Yaml::as_mapping) else {
        return gaps;
    };
    for (name, job) in jobs {
        let name = name.as_str().unwrap_or("?");
        let Some(callee_name) = job
            .as_mapping_get("uses")
            .and_then(Yaml::as_str)
            .and_then(|u| u.strip_prefix(LOCAL))
        else {
            continue;
        };
        // A job's own `permissions:` replaces the workflow's. With neither,
        // the repository default applies, which this file cannot see, so it
        // is a gap: the grant belongs where a review reads it.
        let Some(held) = job.as_mapping_get("permissions").or(top).map(grants) else {
            gaps.push(format!(
                "{caller_name} job {name} calls {callee_name} with no permissions stated"
            ));
            continue;
        };
        let callee = load(&read(callee_name));
        for (who, scope, want) in requested(&callee) {
            if scope == "*" {
                let short = held.iter().all(|(s, l)| s != "*" || *l < want);
                if short {
                    gaps.push(format!(
                        "{caller_name} job {name} calls {callee_name}, whose {who} asks for \
                         every scope at {} that the caller does not grant",
                        if want == 2 { "write" } else { "read" }
                    ));
                }
                continue;
            }
            let have = held_at(&held, &scope);
            if have < want {
                gaps.push(format!(
                    "{caller_name} job {name} grants {scope}: {} but {callee_name}'s {who} asks \
                     for {scope}: {}",
                    ["none", "read", "write"][have as usize],
                    ["none", "read", "write"][want as usize],
                ));
            }
        }
    }
    gaps
}

fn workflows_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(WORKFLOWS)
}

fn read_workflow(name: &str) -> String {
    let path = workflows_dir().join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

#[test]
fn every_local_workflow_call_grants_what_the_workflow_asks_for() {
    let mut gaps = Vec::new();
    let mut calls = 0;
    let mut entries: Vec<_> = std::fs::read_dir(workflows_dir())
        .expect("read .github/workflows")
        .map(|e| e.expect("a directory entry").path())
        .filter(|p| p.extension().is_some_and(|x| x == "yml" || x == "yaml"))
        .collect();
    entries.sort();
    for path in entries {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let text = std::fs::read_to_string(&path).expect("read a workflow");
        calls += text.matches(LOCAL).count();
        gaps.extend(grant_gaps(&name, &text, &read_workflow));
    }
    // release.yml re-runs ci.yml on a tag; if that call ever goes, this
    // test would pass having checked nothing.
    assert!(
        calls > 0,
        "no workflow calls a local workflow; this test checks nothing"
    );
    assert!(
        gaps.is_empty(),
        "a called workflow would be refused at startup:\n{}",
        gaps.join("\n")
    );
}

#[test]
fn the_grant_check_discriminates() {
    let callee = "on: workflow_call\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: x\n    permissions:\n      contents: read\n      actions: read\n    steps: []\n";
    let read = |_: &str| callee.to_owned();
    let short =
        "permissions:\n  contents: read\njobs:\n  ci:\n    uses: ./.github/workflows/ci.yml\n";
    let gaps = grant_gaps("release.yml", short, &read);
    assert_eq!(gaps.len(), 1, "{gaps:?}");
    assert!(
        gaps[0].contains("actions: none") && gaps[0].contains("actions: read"),
        "{gaps:?}"
    );

    let job_level = "permissions:\n  contents: read\njobs:\n  ci:\n    permissions:\n      contents: read\n      actions: read\n    uses: ./.github/workflows/ci.yml\n";
    assert!(grant_gaps("release.yml", job_level, &read).is_empty());

    // A job's own grant replaces the workflow's, it does not add to it.
    let replaced = "permissions:\n  contents: read\n  actions: read\njobs:\n  ci:\n    permissions:\n      contents: read\n    uses: ./.github/workflows/ci.yml\n";
    assert_eq!(grant_gaps("release.yml", replaced, &read).len(), 1);

    assert!(grant_gaps(
        "r.yml",
        "permissions: read-all\njobs:\n  ci:\n    uses: ./.github/workflows/ci.yml\n",
        &read
    )
    .is_empty());

    let write = "on: workflow_call\njobs:\n  a:\n    permissions:\n      contents: write\n";
    let read_w = |_: &str| write.to_owned();
    assert_eq!(
        grant_gaps(
            "r.yml",
            "permissions: read-all\njobs:\n  ci:\n    uses: ./.github/workflows/ci.yml\n",
            &read_w
        )
        .len(),
        1
    );

    let unstated = "jobs:\n  ci:\n    uses: ./.github/workflows/ci.yml\n";
    assert_eq!(grant_gaps("r.yml", unstated, &read).len(), 1);

    // A call to another repository's workflow is not this check's business.
    let remote = "permissions:\n  contents: read\njobs:\n  cli:\n    uses: o/r/.github/workflows/x.yml@abc\n";
    assert!(grant_gaps("r.yml", remote, &read).is_empty());
}
