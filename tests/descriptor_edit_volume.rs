//! An edited security descriptor is written through `$Secure` and read back
//! after the volume is closed and reopened (#1586, ACCESS-04).
//!
//! `descriptor_edit::plan` keeps every byte an edit does not name; this test
//! drives the volume side: the descriptor is read as Windows reads it (through
//! the file's security id and `$Secure:$SII`), the edit is authorized for a
//! supplied token, previewed, and written only after a re-read matches what was
//! previewed. The edited descriptor is added to `$Secure` and the file's
//! security id points at it, so a fresh read-only open sees the same bytes and
//! the same AccessCheck decision.

use crate::common;

use fs_ntfs::access_check::{access_check, GenericMapping, Privileges, Token, SE_GROUP_ENABLED};
use fs_ntfs::block_io::{BlockIo, PathIo};
use fs_ntfs::descriptor_edit::{
    authorize, plan_io, write_io, AuthorizeError, Edit, EditError, VolumeEditError, ACCESS_DENIED,
    DACL_PROTECTED,
};
use fs_ntfs::mkfs::format_filesystem;
use fs_ntfs::security_descriptor::SecurityDescriptor;
use fs_ntfs::unix_metadata::UnixMetadata;
use fs_ntfs::{read, sds, write};
use std::fs::File;
use std::path::Path;

const VOL_SIZE: u64 = 16 * 1024 * 1024;
/// `S-1-1-0`, Everyone.
const EVERYONE: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
/// `S-1-5-18`, LOCAL SYSTEM.
const SYSTEM: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];

fn fresh_volume(tag: &str) -> (String, PathIo) {
    let img = common::temp_image_path(format!("descriptor_edit_{tag}"));
    let f = File::create(&img).expect("create image");
    f.set_len(VOL_SIZE).expect("set_len");
    drop(f);
    let mut io = PathIo::open_rw(Path::new(&img)).expect("open_rw");
    format_filesystem(&mut io, VOL_SIZE, 4096, 1024, None, Some(1)).expect("format_filesystem");
    write::create_file_io(&mut io, "/", "f").expect("create /f");
    (img, io)
}

fn owner_token(owner: &[u8]) -> Token {
    Token {
        user: owner.to_vec(),
        groups: Vec::new(),
        mandatory_policy: 0,
        privileges: Privileges {
            security: false,
            take_ownership: true,
        },
    }
}

fn data_contents(io: &mut PathIo, path: &str) -> Vec<u8> {
    let record = read::resolve_path(io, path).expect("resolve path");
    read::read_attribute_value(io, record, fs_ntfs::attr_io::AttrType::Data, None)
        .expect("read data")
}

/// The happy path and the close/reopen recheck: authorize the edited
/// descriptor for a supplied token, preview it, write it through `$Secure`,
/// then reopen the image read-only and verify the descriptor bytes, the
/// unaffected file data and the AccessCheck decision survived the reopen.
#[test]
fn an_edited_descriptor_is_written_through_secure_and_survives_reopen() {
    let (img, mut io) = fresh_volume("write_reopen");
    write::write_at_io(&mut io, "/f", 0, b"kept").expect("write /f data");
    let original = sds::file_descriptor_io(&mut io, "/f").expect("read /f descriptor");
    let owner = SecurityDescriptor::parse(&original)
        .expect("original descriptor parses")
        .owner
        .expect("canonical descriptor has an owner")
        .as_bytes()
        .to_vec();
    let edits = [
        Edit::InsertDaclAce {
            index: 0,
            ace_type: ACCESS_DENIED,
            flags: 0,
            mask: 0x2,
            sid: owner.clone(),
        },
        Edit::SetDaclProtected(true),
        Edit::SetGroup(SYSTEM.to_vec()),
    ];
    let before_sd = SecurityDescriptor::parse(&original).expect("parse original");
    let allowed = owner_token(&owner);
    assert_eq!(authorize(&before_sd, &edits, &allowed), Ok(()));
    let denied = Token {
        user: EVERYONE.to_vec(),
        groups: vec![(EVERYONE.to_vec(), SE_GROUP_ENABLED)],
        mandatory_policy: 0,
        privileges: Privileges::default(),
    };
    assert!(matches!(
        authorize(&before_sd, &edits, &denied),
        Err(AuthorizeError::Denied { .. })
    ));
    // The canonical DACL allows the owner write data before the edit. The new
    // deny ACE at index 0 takes that right away.
    let before =
        access_check(&before_sd, &allowed, 0x2, &GenericMapping::FILE).expect("before decision");
    assert!(before.allowed, "the owner may write data before the edit");
    assert_ne!(before.granted & 0x2, 0);

    let plan = plan_io(&mut io, "/f", &edits).expect("plan file edit");
    assert_eq!(plan.before(), original.as_slice());
    assert_ne!(plan.after(), original.as_slice());
    let preview = SecurityDescriptor::parse(plan.after()).expect("preview parses");
    assert_eq!(preview.header.control & DACL_PROTECTED, DACL_PROTECTED);
    assert_eq!(preview.group.map(|s| s.as_bytes()), Some(&SYSTEM[..]));

    // An unsupported edit is refused by name before anything is written.
    <PathIo as BlockIo>::sync(&mut io).expect("sync before refusal");
    let snapshot = common::snapshot_image(&img).expect("snapshot image");
    assert!(matches!(
        plan_io(
            &mut io,
            "/f",
            &[Edit::InsertDaclAce {
                index: 0,
                ace_type: 2,
                flags: 0,
                mask: 1,
                sid: SYSTEM.to_vec(),
            }]
        ),
        Err(VolumeEditError::Edit(EditError::UnsupportedAce {
            ace_type: 2,
            flags: 0,
            ..
        }))
    ));
    assert!(
        common::first_image_difference(snapshot.path(), &img)
            .expect("compare images")
            .is_none(),
        "a refused edit changed the image"
    );
    drop(snapshot);

    let id = write_io(&mut io, "/f", &plan).expect("write edited descriptor");
    assert_ne!(id, 0x100, "the edited descriptor is a new $SDS entry");
    assert_eq!(
        write::read_security_id_io(&mut io, "/f").expect("read security id"),
        Some(id)
    );
    assert_eq!(
        sds::file_descriptor_io(&mut io, "/f").expect("read written descriptor"),
        plan.after()
    );
    let after_sd = SecurityDescriptor::parse(plan.after()).expect("written descriptor parses");
    let after =
        access_check(&after_sd, &allowed, 0x2, &GenericMapping::FILE).expect("after decision");
    assert!(!after.allowed, "the inserted deny ACE refuses write data");
    <PathIo as BlockIo>::sync(&mut io).expect("sync written image");
    drop(io);

    // Close/reopen: a fresh read-only open sees the same descriptor and data,
    // and the supplied token gets the same decision.
    let mut io = PathIo::open_ro(Path::new(&img)).expect("reopen image read-only");
    assert_eq!(
        sds::file_descriptor_io(&mut io, "/f").expect("reopen descriptor"),
        plan.after(),
        "the edited descriptor is what Windows reads after a reopen"
    );
    assert_eq!(
        write::read_security_id_io(&mut io, "/f").expect("reopen security id"),
        Some(id)
    );
    let reopened_bytes = sds::file_descriptor_io(&mut io, "/f").expect("reopen descriptor");
    let reopened_sd =
        SecurityDescriptor::parse(&reopened_bytes).expect("reopened descriptor parses");
    assert_eq!(
        access_check(&reopened_sd, &allowed, 0x2, &GenericMapping::FILE)
            .expect("reopened decision"),
        after,
        "the AccessCheck decision survives a close/reopen"
    );
    assert_eq!(data_contents(&mut io, "/f"), b"kept");
}

/// Changing the owner or group clears the file's set-user-ID bit and a
/// group-executable set-group-ID bit from its explicit `$LXMOD`, as Linux
/// does on chown/chgrp, while a DACL edit leaves them and a file without
/// `$LXMOD` gains none.
#[test]
fn an_ownership_change_strips_set_id_bits_from_the_explicit_mode() {
    let (_img, mut io) = fresh_volume("set_id_strip");
    write::set_unix_metadata_io(
        &mut io,
        "/f",
        &UnixMetadata {
            uid: Some(1000),
            gid: Some(100),
            mode: Some(0o7755),
        },
    )
    .expect("set explicit mode");
    assert_eq!(
        write::read_unix_metadata_io(&mut io, "/f")
            .expect("read unix metadata")
            .mode,
        Some(0o107_755),
        "precondition: set-user-ID, set-group-ID and sticky are stored"
    );
    // A DACL edit changes neither owner nor group, so it strips nothing.
    let acl = [Edit::SetDaclProtected(true)];
    let plan = plan_io(&mut io, "/f", &acl).expect("plan DACL edit");
    write_io(&mut io, "/f", &plan).expect("write DACL edit");
    assert_eq!(
        write::read_unix_metadata_io(&mut io, "/f")
            .expect("read unix metadata")
            .mode,
        Some(0o107_755),
        "a DACL edit leaves the set-ID bits alone"
    );
    // An owner change clears set-user-ID and the group-executable
    // set-group-ID bit, keeping the sticky bit and the permission bits.
    let owner = [Edit::SetOwner(SYSTEM.to_vec())];
    let plan = plan_io(&mut io, "/f", &owner).expect("plan owner edit");
    write_io(&mut io, "/f", &plan).expect("write owner edit");
    assert_eq!(
        write::read_unix_metadata_io(&mut io, "/f")
            .expect("read unix metadata")
            .mode,
        Some(0o101_755),
        "an owner change clears set-user-ID and the executable set-group-ID bit, not sticky"
    );
    // A group change does the same; set-group-ID without group execute is
    // mandatory locking on Linux and stays set.
    write::set_unix_metadata_io(
        &mut io,
        "/f",
        &UnixMetadata {
            uid: Some(1000),
            gid: Some(100),
            mode: Some(0o2755),
        },
    )
    .expect("set non-group-executable set-group-ID mode");
    let group = [Edit::SetGroup(EVERYONE.to_vec())];
    let plan = plan_io(&mut io, "/f", &group).expect("plan group edit");
    write_io(&mut io, "/f", &plan).expect("write group edit");
    assert_eq!(
        write::read_unix_metadata_io(&mut io, "/f")
            .expect("read unix metadata")
            .mode,
        Some(0o100_755),
        "a group change clears set-user-ID but keeps non-group-executable set-group-ID"
    );

    write::create_file_io(&mut io, "/", "plain").expect("create /plain");
    let plan = plan_io(&mut io, "/plain", &[Edit::SetOwner(SYSTEM.to_vec())])
        .expect("plan plain owner edit");
    write_io(&mut io, "/plain", &plan).expect("write plain owner edit");
    assert!(
        write::read_unix_metadata_io(&mut io, "/plain")
            .expect("read plain metadata")
            .mode
            .is_none(),
        "an owner change invents no $LXMOD on a file that has none"
    );
}

/// A preview is written only when the file's descriptor is still the one it
/// was made from; otherwise it is refused as stale and the volume is unchanged.
#[test]
fn a_preview_is_refused_as_stale_after_the_descriptor_changes() {
    let (img, mut io) = fresh_volume("stale");
    let first = plan_io(&mut io, "/f", &[Edit::SetDaclProtected(true)]).expect("first plan");
    let second = plan_io(&mut io, "/f", &[Edit::SetGroup(SYSTEM.to_vec())]).expect("second plan");
    write_io(&mut io, "/f", &second).expect("write second plan");
    <PathIo as BlockIo>::sync(&mut io).expect("sync second write");
    let snapshot = common::snapshot_image(&img).expect("snapshot image");
    assert_eq!(
        write_io(&mut io, "/f", &first),
        Err(VolumeEditError::Edit(EditError::Stale)),
        "a plan made before the descriptor changed must not write"
    );
    assert!(
        common::first_image_difference(snapshot.path(), &img)
            .expect("compare images")
            .is_none(),
        "a stale write changed the image"
    );
    drop(snapshot);

    let current = plan_io(&mut io, "/f", &[]).expect("plan no edits");
    assert_eq!(
        SecurityDescriptor::parse(current.before())
            .expect("parse current")
            .group
            .map(|s| s.as_bytes()),
        Some(&SYSTEM[..])
    );
    assert!(current.before() != first.before());
}

/// An ownership change whose file carries a malformed explicit `$LXMOD`
/// refuses before anything is added to `$Secure`, so the refusal leaves the
/// descriptor, `$Secure` and the file unchanged.
#[test]
fn an_ownership_change_with_a_malformed_lxmod_leaves_secure_unchanged() {
    let (img, mut io) = fresh_volume("malformed_lxmod_refusal");
    write::write_ea_io(&mut io, "/f", b"$LXMOD", &[0x77, 0x77, 0x77], 0)
        .expect("write malformed $LXMOD");
    <PathIo as BlockIo>::sync(&mut io).expect("sync before refusal");
    let snapshot = common::snapshot_image(&img).expect("snapshot image");
    let plan = plan_io(&mut io, "/f", &[Edit::SetOwner(SYSTEM.to_vec())]).expect("plan owner edit");
    assert!(
        write_io(&mut io, "/f", &plan).is_err(),
        "a malformed $LXMOD refuses the ownership change"
    );
    <PathIo as BlockIo>::sync(&mut io).expect("sync after refusal");
    assert!(
        common::first_image_difference(snapshot.path(), &img)
            .expect("compare images")
            .is_none(),
        "a refused ownership change changed the image"
    );
    drop(snapshot);
}

/// Changing the owner or group SID clears the stored Linux file capability,
/// as Linux's `chown`/`chgrp` clears `security.capability`; a DACL-only edit
/// keeps it, and unrelated EAs and file data survive either edit.
#[test]
fn an_ownership_change_clears_the_stored_file_capability() {
    let (img, mut io) = fresh_volume("ownership_clears_capability");
    write::write_at_io(&mut io, "/f", 0, b"kept").expect("write /f data");
    write::write_ea_io(&mut io, "/f", b"USER.KEEP", b"kept", 0).expect("write unrelated EA");
    let mut capability = vec![0u8; 20];
    capability[..4].copy_from_slice(&0x0200_0001u32.to_le_bytes());
    capability[4..8].copy_from_slice(&1u32.to_le_bytes());

    write::set_security_capability_io(&mut io, "/f", &capability).expect("set capability");
    let protect = plan_io(&mut io, "/f", &[Edit::SetDaclProtected(true)]).expect("plan DACL edit");
    write_io(&mut io, "/f", &protect).expect("write DACL edit");
    assert_eq!(
        write::read_security_capability_io(&mut io, "/f").expect("read capability"),
        Some(capability.clone()),
        "a DACL-only edit is not an ownership change and keeps the capability"
    );

    let owner = plan_io(&mut io, "/f", &[Edit::SetOwner(SYSTEM.to_vec())]).expect("plan owner");
    write_io(&mut io, "/f", &owner).expect("write owner change");
    assert_eq!(
        write::read_security_capability_io(&mut io, "/f").expect("read capability after chown"),
        None,
        "changing the owner SID clears the file capability as chown does"
    );
    assert!(
        write::list_eas_io(&mut io, "/f")
            .expect("list EAs")
            .iter()
            .any(|ea| ea.name == b"USER.KEEP" && ea.value == b"kept"),
        "the unrelated EA survives the ownership change"
    );
    assert_eq!(data_contents(&mut io, "/f"), b"kept");

    write::set_security_capability_io(&mut io, "/f", &capability).expect("set capability again");
    let group = plan_io(&mut io, "/f", &[Edit::SetGroup(EVERYONE.to_vec())]).expect("plan group");
    write_io(&mut io, "/f", &group).expect("write group change");
    assert_eq!(
        write::read_security_capability_io(&mut io, "/f").expect("read capability after chgrp"),
        None,
        "changing the group SID clears the file capability as chgrp does"
    );
    assert_eq!(data_contents(&mut io, "/f"), b"kept");
    let _ = img;
}
