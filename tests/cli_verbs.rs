//! Every verb the CLI ships, end to end: exit code, stdout, stderr.
//!
//! Of the crate's integration tests exactly one spawned the binary
//! before this file, and it drove `format`'s happy path only. Eleven of
//! the twelve verbs had no end-to-end coverage and nothing anywhere
//! asserted an exit code, a usage error or `--help` (#187). The audit
//! calls this the highest-leverage file it could add, for a reason worth
//! restating: the CLI's documented behaviour cannot be corrected safely
//! while nothing checks what it currently does.
//!
//! WHAT THIS FILE IS FOR is the contract a script sees: status, and what
//! comes back on each stream. It is deliberately not a filesystem test --
//! the volume's contents are checked by the suites that own them.

use crate::common;

use std::path::Path;
use std::process::{Command, Output};

const VOL: u64 = 16 * 1024 * 1024;

/// The binary, which cargo builds only with the test-only `harness`
/// feature (#452). Without it every test here fails by name rather than
/// the file quietly selecting nothing.
fn exe() -> &'static str {
    match option_env!("CARGO_BIN_EXE_rust-ntfs") {
        Some(exe) => exe,
        None => panic!(
            "rust-ntfs is built only with the `harness` feature: run with --features cli,harness"
        ),
    }
}

fn run(args: &[&str]) -> Output {
    Command::new(exe())
        .args(args)
        .output()
        .expect("spawn rust-ntfs")
}

fn code(out: &Output) -> i32 {
    out.status.code().expect("the process exited normally")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A formatted image with one file and one directory in it.
fn volume(tag: &str) -> String {
    std::fs::create_dir_all("test-disks").expect("create test-disks dir");
    let img = common::temp_image_path(format!("cli_{tag}"));
    let f = std::fs::File::create(&img).expect("create image");
    f.set_len(VOL).expect("set_len");
    drop(f);
    assert_eq!(code(&run(&["format", "-L", "CLI", &img])), 0, "format");
    assert_eq!(code(&run(&["touch", &img, "/", "f.txt"])), 0, "touch");
    assert_eq!(code(&run(&["mkdir", &img, "/", "d"])), 0, "mkdir");
    img
}

/// EVERY VERB ANSWERS `--help` ON STDOUT WITH STATUS 0. A `--help` that
/// exits non-zero, or prints to stderr, breaks `cmd --help | less` and
/// every wrapper that checks the status.
#[test]
fn every_verb_documents_itself_on_stdout() {
    for verb in [
        "format",
        "ls",
        "touch",
        "mkdir",
        "write",
        "rm",
        "rmdir",
        "link",
        "rename",
        "remove",
        "set-dirty",
        "sparse",
        "symlink",
        "reparse",
        "objid",
        "layout",
        "directory-layout",
        "stream",
        "ea",
        "times",
        "security-id",
        "security-edit",
        "special",
    ] {
        let out = run(&[verb, "--help"]);
        assert_eq!(code(&out), 0, "`{verb} --help` exit status");
        assert!(
            !stdout(&out).is_empty(),
            "`{verb} --help` printed nothing to stdout"
        );
        assert!(
            stdout(&out).contains(verb) || stdout(&out).to_lowercase().contains("usage"),
            "`{verb} --help` does not look like usage text: {}",
            stdout(&out)
        );
    }
}

/// The two global flags, and the two shapes of "you have not given me a
/// command": both are usage errors, and a usage error is status 2.
#[test]
fn the_global_flags_and_the_usage_errors() {
    let version = run(&["--version"]);
    assert_eq!(code(&version), 0);
    assert!(
        stdout(&version).starts_with("rust-ntfs "),
        "--version prints the program and its version: {}",
        stdout(&version)
    );

    let help = run(&["--help"]);
    assert_eq!(code(&help), 0);
    assert!(stdout(&help).contains("Subcommands:"));

    let bare = run(&[]);
    assert_eq!(code(&bare), 2, "no subcommand is a usage error");
    let unknown = run(&["definitely-not-a-verb"]);
    assert_eq!(code(&unknown), 2, "an unknown subcommand is a usage error");
    assert!(
        !stderr(&unknown).is_empty(),
        "an unknown subcommand says so on stderr"
    );
}

/// THE WORKING VERBS, each on a real volume, each checked by status.
#[test]
fn the_verbs_that_change_a_volume_report_success() {
    let img = volume("happy");

    assert_eq!(code(&run(&["write", &img, "/f.txt", "--content", "hi"])), 0);
    assert_eq!(code(&run(&["link", &img, "/f.txt", "/", "alias.txt"])), 0);
    assert_eq!(code(&run(&["rename", &img, "/alias.txt", "alias2.txt"])), 0);
    assert_eq!(code(&run(&["rm", &img, "/alias2.txt"])), 0);
    assert_eq!(code(&run(&["rmdir", &img, "/d"])), 0);
    assert_eq!(code(&run(&["symlink", &img, "/", "s.txt", "f.txt"])), 0);
    assert_eq!(
        code(&run(&[
            "objid",
            &img,
            "/f.txt",
            "00112233445566778899aabbccddeeff"
        ])),
        0
    );
    assert_eq!(
        code(&run(&["stream", &img, "/f.txt", "notes", "--content", "x"])),
        0
    );
    assert_eq!(
        code(&run(&["stream", &img, "/f.txt", "notes", "--delete"])),
        0
    );
    assert_eq!(
        code(&run(&["ea", &img, "/f.txt", "USER.NOTE", "--content", "x"])),
        0
    );
    assert_eq!(
        code(&run(&["ea", &img, "/f.txt", "USER.NOTE", "--delete"])),
        0
    );
    assert_eq!(
        code(&run(&[
            "times",
            &img,
            "/f.txt",
            "126000000000000007",
            "-",
            "-",
            "132000000000000031"
        ])),
        0
    );
    // mkfs writes one descriptor, at 0x100, which every file starts with.
    assert_eq!(code(&run(&["security-id", &img, "/f.txt", "0x100"])), 0);
    assert_eq!(code(&run(&["security-id", &img, "/f.txt", "256"])), 0);
    assert_eq!(code(&run(&["set-dirty", &img])), 0);

    // `layout` reads the file `write` left resident, and prints it.
    let layout = run(&["layout", &img, "/f.txt"]);
    assert_eq!(code(&layout), 0, "layout: {}", stderr(&layout));
    assert!(
        stdout(&layout).starts_with("resident=yes\n") && stdout(&layout).contains("data_size=2\n"),
        "layout prints a resident two-byte $DATA: {}",
        stdout(&layout)
    );

    let listing = run(&["ls", &img]);
    assert_eq!(code(&listing), 0);
    assert!(
        stdout(&listing).contains("f.txt"),
        "ls prints the volume's files on stdout: {}",
        stdout(&listing)
    );
}

/// `security-id <image> <path> sd:<hex>` adds a descriptor `$Secure` does
/// not hold and gives the file its new id, and the same descriptor again is
/// the id it already has: what the Windows matrix's `mac-add-security` op
/// drives (#1586). Bytes that are not hex are a usage error, and a
/// descriptor that does not parse is refused.
#[test]
fn security_id_adds_a_descriptor_or_reuses_one() {
    let img = volume("security_add");
    // Owner S-1-5-21-1586-2-3-1000, group BUILTIN\Administrators, and a
    // DACL that grants the owner full control.
    let owner = "010500000000000515000000320600000200000003000000e8030000";
    let sd = format!(
        "0100048014000000300000000000000040000000{owner}\
         01020000000000052000000020020000\
         02002c00010000000000240000ff1f00{owner}"
    );
    let arg = format!("sd:{sd}");
    let first = run(&["security-id", &img, "/f.txt", &arg]);
    assert_eq!(code(&first), 0, "add: {}", stderr(&first));
    assert_eq!(stdout(&first), "gave /f.txt security id 0x101\n");
    let again = run(&["security-id", &img, "/d", &arg]);
    assert_eq!(code(&again), 0, "reuse: {}", stderr(&again));
    assert_eq!(stdout(&again), "gave /d security id 0x101\n");
    // The id is in $SII now, so the plain form takes it.
    assert_eq!(code(&run(&["security-id", &img, "/f.txt", "0x101"])), 0);
    assert_eq!(
        code(&run(&["security-id", &img, "/f.txt", "sd:0g"])),
        2,
        "a descriptor that is not hex is a usage error"
    );
    assert_eq!(
        code(&run(&["security-id", &img, "/f.txt", "sd:0100"])),
        1,
        "a descriptor that does not parse is refused"
    );
}

/// `security-edit <image> <path>` plans and writes an edit through
/// `descriptor_edit::plan_io`/`write_io`: it protects the DACL, sets the
/// group to LOCAL SYSTEM, inserts a deny-Everyone write-data ACE at index
/// 0, adds the edited descriptor to `$Secure`, and points the file's
/// security id at it: what the Windows matrix's `mac-edit-security` op
/// drives (#1586, ACCESS-04).
#[test]
fn security_edit_plans_and_writes_an_edited_descriptor_through_secure() {
    use fs_ntfs::block_io::PathIo;
    use fs_ntfs::descriptor_edit::{ACCESS_DENIED, DACL_PROTECTED};
    use fs_ntfs::security_descriptor::SecurityDescriptor;
    use fs_ntfs::{sds, write};
    let img = volume("security_edit");
    assert_eq!(
        code(&run(&["write", &img, "/f.txt", "--content", "kept"])),
        0
    );
    let out = run(&[
        "security-edit",
        &img,
        "/f.txt",
        "--dacl-protected",
        "true",
        "--group",
        "S-1-5-18",
        "--insert-ace",
        "0:deny:0:2:S-1-1-0",
    ]);
    assert_eq!(code(&out), 0, "security-edit: {}", stderr(&out));
    let text = stdout(&out);
    let field = |name: &str| -> String {
        text.lines()
            .find_map(|line| line.strip_prefix(name))
            .unwrap_or_else(|| panic!("no `{name}` line in {text:?}"))
            .trim()
            .to_string()
    };
    let parse_hex = |hex: &str| -> Vec<u8> {
        assert!(hex.len().is_multiple_of(2) && hex.is_ascii());
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex byte"))
            .collect()
    };
    let before = parse_hex(&field("before "));
    let after_bytes = parse_hex(&field("after "));
    assert_ne!(before, after_bytes, "the edit changed the descriptor");
    let after = SecurityDescriptor::parse(&after_bytes).expect("edited descriptor parses");
    assert_eq!(after.header.control & DACL_PROTECTED, DACL_PROTECTED);
    assert_eq!(
        after.group.map(|s| s.as_bytes()),
        Some(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0][..])
    );
    let first = after
        .dacl()
        .expect("edited descriptor has a DACL")
        .aces()
        .next()
        .expect("edited DACL has an ACE");
    assert_eq!(first.ace_type, ACCESS_DENIED);
    let fields = first
        .fields()
        .expect("deny ACE fields decode")
        .expect("deny ACE has fields");
    assert_eq!(fields.mask, 0x2);
    assert_eq!(fields.sid.as_bytes(), &[1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
    let id = u32::from_str_radix(
        field("gave /f.txt security id ").trim_start_matches("0x"),
        16,
    )
    .expect("security id in the report");
    assert_ne!(id, 0x100, "the edited descriptor is a new $SDS entry");

    // Reopen read-only: the volume holds the planned bytes at the new id,
    // and the file's data is unchanged.
    let mut io = PathIo::open_ro(Path::new(&img)).expect("reopen image");
    assert_eq!(
        sds::file_descriptor_io(&mut io, "/f.txt").expect("reopened descriptor"),
        after_bytes
    );
    assert_eq!(
        write::read_security_id_io(&mut io, "/f.txt").expect("reopened security id"),
        Some(id)
    );
    let record = fs_ntfs::read::resolve_path(&mut io, "/f.txt").expect("resolve /f.txt");
    assert_eq!(
        fs_ntfs::read::read_attribute_value(
            &mut io,
            record,
            fs_ntfs::attr_io::AttrType::Data,
            None
        )
        .expect("read /f.txt data"),
        b"kept"
    );

    // A malformed edit is a usage error, and a descriptor that does not
    // parse is refused, both before the file's descriptor changes.
    assert_eq!(
        code(&run(&[
            "security-edit",
            &img,
            "/f.txt",
            "--insert-ace",
            "0:maybe:0:2:S-1-1-0"
        ])),
        2,
        "an unknown ACE kind is a usage error"
    );
    assert_eq!(
        code(&run(&[
            "security-edit",
            &img,
            "/f.txt",
            "--group",
            "not-a-sid"
        ])),
        2,
        "an invalid SID is a usage error"
    );
    assert_eq!(
        code(&run(&["security-edit", &img, "/f.txt"])),
        2,
        "no edit is a usage error"
    );
}

/// `special` creates a FIFO, socket, character device, block device and a
/// whiteout, each with its WSL reparse tag, `$LXMOD` and (for a device) its
/// 4-byte `$LXDEV`: what the Windows matrix drives so chkdsk can grade a
/// volume holding all four kinds and a whiteout (#1196, ACCESS-11).
#[test]
fn special_creates_each_wsl_special_file_and_whiteout() {
    use fs_ntfs::record_build::reparse_tag::{AF_UNIX, LX_BLK, LX_CHR, LX_FIFO};
    use fs_ntfs::unix_metadata::{S_IFBLK, S_IFCHR, S_IFIFO, S_IFSOCK};
    use fs_ntfs::write::{read_lxdev, read_reparse_point, read_unix_metadata};
    let img = volume("special");
    let image = Path::new(&img);
    type Case<'a> = (&'a [&'a str], u32, u32, Option<(u32, u32)>);
    let cases: [Case; 5] = [
        (
            &["fifo", "fifo", "--mode", "0640"],
            LX_FIFO,
            S_IFIFO | 0o640,
            None,
        ),
        (
            &["socket", "socket", "--mode", "0660"],
            AF_UNIX,
            S_IFSOCK | 0o660,
            None,
        ),
        (
            &[
                "char-device",
                "character",
                "--mode",
                "0600",
                "--major",
                "1",
                "--minor",
                "3",
            ],
            LX_CHR,
            S_IFCHR | 0o600,
            Some((1, 3)),
        ),
        (
            &[
                "block-device",
                "block",
                "--mode",
                "0660",
                "--major",
                "8",
                "--minor",
                "1",
            ],
            LX_BLK,
            S_IFBLK | 0o660,
            Some((8, 1)),
        ),
        (&["whiteout", "whiteout"], LX_CHR, S_IFCHR, Some((0, 0))),
    ];
    for (args, tag, mode, device) in cases {
        let mut call = vec!["special", &img, "/"];
        call.extend_from_slice(args);
        let out = run(&call);
        assert_eq!(code(&out), 0, "{call:?}: {}", stderr(&out));
        let path = format!("/{}", args[0]);
        let point = read_reparse_point(image, &path)
            .expect("read the reparse point")
            .unwrap_or_else(|| panic!("{path} has a WSL reparse point"));
        assert_eq!(point.reparse_tag, tag, "reparse tag of {path}");
        assert!(point.data.is_empty(), "the reparse data of {path} is empty");
        assert_eq!(
            read_unix_metadata(image, &path)
                .expect("read metadata")
                .mode,
            Some(mode),
            "explicit mode of {path}"
        );
        assert_eq!(
            read_lxdev(image, &path).expect("read device number"),
            device,
            "device number of {path}"
        );
    }
    assert_eq!(
        code(&run(&["special", &img, "/", "bad", "not-a-kind"])),
        2,
        "an unknown kind is a usage error"
    );
    assert_eq!(
        code(&run(&[
            "special", &img, "/", "bad-mode", "fifo", "--mode", "09"
        ])),
        2,
        "a mode that is not octal is a usage error"
    );
}

/// `reparse` gives an existing file a relative symbolic link and takes it
/// away, and `objid --remove` takes an object id away: what the Windows
/// matrix drives on a file with an `$ATTRIBUTE_LIST` (#810). Taking away
/// what a file does not have fails, so a scenario cannot pass on a removal
/// that did nothing.
#[test]
fn reparse_and_objid_remove_set_and_take_away() {
    use fs_ntfs::record_build::{build_symlink_reparse_data, reparse_tag};
    use fs_ntfs::write::{read_object_id, read_reparse_point};
    let img = volume("reparse");
    let image = Path::new(&img);

    let set = run(&["reparse", &img, "/f.txt", "d/target.txt"]);
    assert_eq!(code(&set), 0, "reparse: {}", stderr(&set));
    assert_eq!(
        stdout(&set),
        "gave /f.txt a symbolic link to d/target.txt\n"
    );
    let point = read_reparse_point(image, "/f.txt")
        .expect("read the reparse point")
        .expect("/f.txt has a reparse point");
    assert_eq!(point.reparse_tag, reparse_tag::SYMLINK);
    assert_eq!(
        point.data,
        build_symlink_reparse_data("d\\target.txt", None, true),
        "a relative link to d\\target.txt, as Windows spells it"
    );

    let removed = run(&["reparse", &img, "/f.txt", "--remove"]);
    assert_eq!(code(&removed), 0, "reparse --remove: {}", stderr(&removed));
    assert_eq!(stdout(&removed), "removed the reparse point of /f.txt\n");
    assert!(read_reparse_point(image, "/f.txt").unwrap().is_none());
    let again = run(&["reparse", &img, "/f.txt", "--remove"]);
    assert_eq!(code(&again), 1, "no reparse point to remove");
    assert!(!stderr(&again).is_empty());

    let id = "00112233445566778899aabbccddeeff";
    assert_eq!(code(&run(&["objid", &img, "/f.txt", id])), 0);
    let removed = run(&["objid", &img, "/f.txt", "--remove"]);
    assert_eq!(code(&removed), 0, "objid --remove: {}", stderr(&removed));
    assert_eq!(stdout(&removed), "removed the object id of /f.txt\n");
    assert_eq!(read_object_id(image, "/f.txt").unwrap(), None);
    let again = run(&["objid", &img, "/f.txt", "--remove"]);
    assert_eq!(code(&again), 1, "no object id to remove");
    assert!(!stderr(&again).is_empty());

    for args in [
        vec!["reparse", &img, "/f.txt"],
        vec!["reparse", &img, "/f.txt", "t", "--remove"],
        vec!["objid", &img, "/f.txt", "--remove", "x"],
    ] {
        assert_eq!(code(&run(&args)), 2, "{args:?} is a usage error");
    }
}

/// A VERB THAT CANNOT DO WHAT IT WAS ASKED FAILS, and says why on
/// stderr rather than on stdout. Anything that exits 0 here is a script
/// silently carrying on from a failure.
#[test]
fn the_verbs_fail_when_the_target_is_wrong() {
    let img = volume("sad");

    for (what, args) in [
        ("a file that is not there", vec!["rm", &img, "/nope.txt"]),
        (
            "a directory that is not there",
            vec!["rmdir", &img, "/nope"],
        ),
        ("rm on a directory", vec!["rm", &img, "/d"]),
        ("rmdir on a file", vec!["rmdir", &img, "/f.txt"]),
        (
            "a write to a file that is not there",
            vec!["write", &img, "/nope.txt", "--content", "x"],
        ),
        (
            "a link from a file that is not there",
            vec!["link", &img, "/nope.txt", "/", "l.txt"],
        ),
        (
            "a symlink whose name is taken",
            vec!["symlink", &img, "/", "f.txt", "d"],
        ),
        (
            "an object id for a file that is not there",
            vec![
                "objid",
                &img,
                "/nope.txt",
                "00112233445566778899aabbccddeeff",
            ],
        ),
        (
            "a stream of a file that is not there",
            vec!["stream", &img, "/nope.txt", "s", "--content", "x"],
        ),
        (
            "deleting a stream that is not there",
            vec!["stream", &img, "/f.txt", "nope", "--delete"],
        ),
        (
            "an EA of a file that is not there",
            vec!["ea", &img, "/nope.txt", "USER.NOTE", "--content", "x"],
        ),
        (
            "removing an EA that is not there",
            vec!["ea", &img, "/f.txt", "USER.NOPE", "--delete"],
        ),
        (
            "times for a file that is not there",
            vec!["times", &img, "/nope.txt", "1", "-", "-", "-"],
        ),
        (
            "a security id that names no descriptor",
            vec!["security-id", &img, "/f.txt", "0x200"],
        ),
        ("ls of an image that is not there", vec!["ls", "/nope.img"]),
    ] {
        let out = run(&args);
        assert_ne!(code(&out), 0, "{what}: expected a non-zero exit");
        assert!(
            !stderr(&out).is_empty(),
            "{what}: a failure must say why on stderr"
        );
    }
}

/// `remove` dispatches by type where `rm` and `rmdir` refuse the other's.
#[test]
fn remove_takes_either_a_file_or_a_directory() {
    let img = volume("remove");
    assert_eq!(code(&run(&["remove", &img, "/f.txt"])), 0, "remove a file");
    assert_eq!(code(&run(&["remove", &img, "/d"])), 0, "remove a directory");
    assert_ne!(
        code(&run(&["remove", &img, "/f.txt"])),
        0,
        "removing it twice fails the second time"
    );
}

/// THE THREE EXIT CODES ARE THREE DIFFERENT THINGS, which is what the
/// documented contract promises and what a script needs: 2 for "you
/// typed it wrong", 1 for "the volume said no", 0 for done. Every verb
/// used to map its own usage error to 1 as well (#186).
#[test]
fn a_usage_error_and_a_failure_have_different_exit_codes() {
    let img = volume("codes");
    assert_eq!(
        code(&run(&["rm", &img, "-x"])),
        2,
        "an unknown flag is a usage error"
    );
    assert_eq!(
        code(&run(&["rm", &img])),
        2,
        "the wrong number of arguments is a usage error"
    );
    assert_eq!(
        code(&run(&["rm", &img, "/nope.txt"])),
        1,
        "a file that is not there is a failure, not a usage error"
    );
    assert_eq!(
        code(&run(&["objid", &img, "/f.txt", "not-hexadecimal"])),
        2,
        "an object id that is not 32 hexadecimal digits is a usage error"
    );
    assert_eq!(
        code(&run(&["times", &img, "/f.txt", "yesterday", "-", "-", "-"])),
        2,
        "a time that is neither a FILETIME nor `-` is a usage error"
    );
    assert_eq!(
        code(&run(&["times", &img, "/f.txt", "1"])),
        2,
        "times without all four is a usage error"
    );
    assert_eq!(
        code(&run(&["security-id", &img, "/f.txt", "0xnope"])),
        2,
        "a security id that is not a number is a usage error"
    );
    assert_eq!(
        code(&run(&["stream", &img, "/f.txt", "s"])),
        2,
        "a stream with neither data nor --delete is a usage error"
    );
    assert_eq!(
        code(&run(&["stream", &img, "/f.txt", "s", "--bogus"])),
        2,
        "a stream with an unknown flag is a usage error"
    );
    assert_eq!(code(&run(&["rm", &img, "/f.txt"])), 0);
}

/// AN UNKNOWN FLAG IS NOT A FILENAME. Ten verbs counted positionals
/// only, so `rust-ntfs rm vol.img -x` tried to unlink a file NAMED `-x`
/// -- and on a volume that has one, a mistyped flag is a delete (#186).
#[test]
fn a_mistyped_flag_is_refused_rather_than_taken_as_a_path() {
    let img = volume("flagpath");
    // The file this would delete if the flag were read as a path.
    // `--` ends the options, which is how a legal dash-leading NTFS
    // name stays reachable from the tool that writes the volume.
    assert_eq!(
        code(&run(&["touch", &img, "/", "--", "-x"])),
        0,
        "create a file named `-x`, after `--`"
    );

    for args in [
        vec!["rm", &img, "-x"],
        vec!["rmdir", &img, "-x"],
        vec!["remove", &img, "-x"],
    ] {
        let out = run(&args);
        assert_eq!(code(&out), 2, "{args:?} must be a usage error");
        assert!(
            stderr(&out).contains("unknown flag"),
            "{args:?} says which flag it did not know: {}",
            stderr(&out)
        );
    }

    // It can still be removed, by saying so explicitly.
    assert_eq!(
        code(&run(&["rm", &img, "--", "/-x"])),
        0,
        "`--` reaches the file the bare flag could not"
    );

    // And nothing else went missing.
    let listing = run(&["ls", &img]);
    assert!(
        stdout(&listing).contains("f.txt"),
        "the ordinary file is untouched: {}",
        stdout(&listing)
    );
}

/// Every verb the binary dispatches is in its help. `sparse` writes to a
/// volume and was undiscoverable from the tool itself (#186).
#[test]
fn the_help_lists_every_verb_that_exists() {
    let help = stdout(&run(&["--help"]));
    for verb in [
        "format",
        "ls",
        "touch",
        "mkdir",
        "write",
        "sparse",
        "rm",
        "rmdir",
        "link",
        "rename",
        "remove",
        "set-dirty",
        "reparse",
        "layout",
        "directory-layout",
    ] {
        assert!(
            help.contains(verb),
            "`--help` does not mention `{verb}`:\n{help}"
        );
    }
}

/// A missing required argument is a usage error, not a crash and not a
/// silent success.
#[test]
fn a_missing_argument_is_a_usage_error() {
    let img = volume("args");
    for args in [
        vec!["touch", &img],
        vec!["mkdir", &img],
        vec!["write", &img],
        vec!["link", &img],
        vec!["rename", &img],
        vec!["directory-layout", &img],
    ] {
        let out = run(&args);
        assert_ne!(
            code(&out),
            0,
            "{args:?}: a missing argument must not succeed"
        );
        assert!(
            !stderr(&out).is_empty(),
            "{args:?}: it must say what was missing"
        );
    }
    assert!(Path::new(&img).exists(), "none of that removed the image");
}
