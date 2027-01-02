//! rust-ntfs — unified NTFS CLI (format, list, write, delete).
//!
//! Subcommand dispatcher for the operations the matrix runner and
//! one-off NTFS work both need. (It said "the four operations" and then
//! listed ten, for a binary that dispatched twelve -- #186.)
//!
//!   format     Build a fresh NTFS volume on a pre-sized image / device.
//!   ls         Read-only recursive directory walk.
//!   touch      Create an empty file.
//!   mkdir      Create a directory.
//!   write      Write bytes to an existing file's unnamed `$DATA`.
//!   sparse     Write a file's `$DATA` as a SPARSE stream.
//!   rm         Remove a regular file.
//!   rmdir      Remove an empty directory.
//!   link       Create a hard link to an existing file.
//!   rename     Rename an entry within its parent directory.
//!   remove     POSIX-style remove (dispatches file/dir by type).
//!   set-dirty  Mark a volume dirty (test-scenario helper).
//!   symlink    Create a symbolic link (a reparse point).
//!   reparse    Give an existing file a symbolic-link reparse point, or remove it.
//!   objid      Give a file an object id, or remove it.
//!   layout     Print how a file's `$DATA` is stored (flags, sizes, runs).
//!   stream     Write or delete one of a file's named streams.
//!   ea         Set or remove one of a file's extended attributes.
//!   times      Set a file's four `$STANDARD_INFORMATION` times.
//!   security-id  Point a file at a descriptor already in `$Secure`.
//!   security-edit  Plan and write an edit to a file's security descriptor.
//!   special      Create a WSL special file or whiteout.
//!
//! Single binary so distribution (GitHub releases, Homebrew taps) ships
//! one artefact rather than four. Each subcommand lives in its own
//! module so the per-command help / argv parsing stays small.
//!
//! Exit codes: 0 success, 1 failure, 2 usage error. Kept by every verb
//! through `cli::finish`, not only by this dispatcher -- see `cli.rs`.

mod cli;
mod directory_layout;
mod ea;
mod format;
mod layout;
mod link;
mod ls;
mod mkdir;
mod objid;
mod remove;
mod rename;
mod reparse;
mod rm;
mod rmdir;
mod security_edit;
mod security_id;
mod set_dirty;
mod sparse;
mod special;
mod stream;
mod symlink;
mod times;
mod touch;
mod write;

use std::process::ExitCode;

const HELP: &str = "\
Usage: rust-ntfs <subcommand> [options]

Subcommands:
  format  Format a pre-sized device or image as NTFS.
  ls      Recursively list entries in an NTFS image.
  touch   Create an empty file.
  mkdir   Create a directory.
  write   Write bytes to an existing file's $DATA stream.
  rm      Remove a regular file.
  rmdir   Remove an empty directory.
  link    Create a hard link to an existing file.
  rename  Rename an entry within its parent directory.
  remove  POSIX-style remove (dispatches file/dir by type).
  sparse  Write a file's $DATA as a SPARSE stream (holes, no clusters).
  set-dirty  Mark an NTFS volume as dirty (test-scenario helper).
  symlink    Create a symbolic link (a reparse point).
  reparse    Give an existing file a symbolic-link reparse point, or remove it.
  objid      Give a file an object id, or remove it.
  layout     Print how a file's $DATA is stored (flags, sizes, runs).
  directory-layout  Assert a listed directory's resident or spilled index shape.
  stream     Write or delete one of a file's named streams.
  ea         Set or remove one of a file's extended attributes.
  times      Set a file's creation, modification, change and access times.
  security-id  Point a file at a security descriptor already in $Secure.
  security-edit  Plan and write an edit to a file's security descriptor.
  special      Create a WSL special file or whiteout.

Run `rust-ntfs <subcommand> --help` for per-subcommand options.

Global flags:
  -V, --version   Print version and exit.
  -h, --help      Print this help and exit.
";

fn main() -> ExitCode {
    let mut args = std::env::args();
    args.next(); // argv[0]
    let Some(subcmd) = args.next() else {
        print!("{HELP}");
        return ExitCode::from(2);
    };
    let rest: Vec<String> = args.collect();
    match subcmd.as_str() {
        "format" => format::run(rest, "rust-ntfs format"),
        "ls" => ls::run(rest),
        "touch" => touch::run(rest),
        "mkdir" => mkdir::run(rest),
        "write" => write::run(rest),
        "rm" => rm::run(rest),
        "rmdir" => rmdir::run(rest),
        "sparse" => sparse::run(rest),
        "link" => link::run(rest),
        "rename" => rename::run(rest),
        "remove" => remove::run(rest),
        "set-dirty" => set_dirty::run(rest),
        "symlink" => symlink::run(rest),
        "reparse" => reparse::run(rest),
        "objid" => objid::run(rest),
        "layout" => layout::run(rest),
        "directory-layout" => directory_layout::run(rest),
        "stream" => stream::run(rest),
        "ea" => ea::run(rest),
        "times" => times::run(rest),
        "security-id" => security_id::run(rest),
        "security-edit" => security_edit::run(rest),
        "special" => special::run(rest),
        "-h" | "--help" => {
            print!("{HELP}");
            ExitCode::SUCCESS
        }
        "-V" | "--version" => {
            println!("rust-ntfs {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("rust-ntfs: unknown subcommand: {other}\n\n{HELP}");
            ExitCode::from(2)
        }
    }
}
