//! Windows' own AccessCheckByType grades `fs_ntfs::access_check` (#1586,
//! ACCESS-03). The token is an impersonation copy of this process's token,
//! read back through GetTokenInformation into an explicit `Token`; Windows
//! authors every descriptor from SDDL. Neither side builds the other's input.
//! Run on Windows: cargo test --test main -- access_check_windows_oracle::.
#![cfg(windows)]

use fs_ntfs::access_check::{
    access_check, created_descriptor, explain, Decision, GenericMapping, NewObject, Privileges,
    RightExplanation, Source, Token,
};
use fs_ntfs::descriptor_edit::{authorize, required_access, AuthorizeError, Edit};
use fs_ntfs::security_descriptor::SecurityDescriptor;
use std::ffi::c_void;
use std::ptr;

#[link(name = "advapi32")]
extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        text: *const u16,
        revision: u32,
        out: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
    fn ConvertSidToStringSidW(sid: *const c_void, text: *mut *mut u16) -> i32;
    fn GetLengthSid(sid: *const c_void) -> u32;
    fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
    fn DuplicateToken(token: *mut c_void, level: u32, duplicate: *mut *mut c_void) -> i32;
    fn GetTokenInformation(
        token: *mut c_void,
        class: u32,
        info: *mut c_void,
        len: u32,
        returned: *mut u32,
    ) -> i32;
    fn LookupPrivilegeValueW(system: *const u16, name: *const u16, luid: *mut u64) -> i32;
    fn MapGenericMask(mask: *mut u32, mapping: *const [u32; 4]);
    fn AccessCheckByType(
        sd: *const c_void,
        principal_self: *mut c_void,
        token: *mut c_void,
        desired: u32,
        object_types: *mut c_void,
        object_type_count: u32,
        mapping: *const [u32; 4],
        privileges: *mut c_void,
        privileges_len: *mut u32,
        granted: *mut u32,
        status: *mut i32,
    ) -> i32;
    fn GetSecurityDescriptorOwner(sd: *const c_void, sid: *mut *mut c_void, d: *mut i32) -> i32;
    fn GetSecurityDescriptorGroup(sd: *const c_void, sid: *mut *mut c_void, d: *mut i32) -> i32;
    fn GetSecurityDescriptorDacl(
        sd: *const c_void,
        present: *mut i32,
        acl: *mut *mut c_void,
        defaulted: *mut i32,
    ) -> i32;
    fn GetAce(acl: *const c_void, index: u32, ace: *mut *mut c_void) -> i32;
    fn InitializeAcl(acl: *mut c_void, size: u32, revision: u32) -> i32;
    fn AddAce(acl: *mut c_void, revision: u32, start: u32, list: *const c_void, len: u32) -> i32;
    fn AddAccessAllowedAce(acl: *mut c_void, revision: u32, mask: u32, sid: *mut c_void) -> i32;
    fn InitializeSecurityDescriptor(sd: *mut c_void, revision: u32) -> i32;
    fn SetSecurityDescriptorOwner(sd: *mut c_void, owner: *mut c_void, defaulted: i32) -> i32;
    fn SetSecurityDescriptorGroup(sd: *mut c_void, group: *mut c_void, defaulted: i32) -> i32;
    fn SetSecurityDescriptorDacl(
        sd: *mut c_void,
        present: i32,
        acl: *mut c_void,
        defaulted: i32,
    ) -> i32;
    fn IsValidSecurityDescriptor(sd: *const c_void) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

/// `SID_AND_ATTRIBUTES`, laid out as Windows declares it.
#[repr(C)]
struct SidAndAttributes {
    sid: *const c_void,
    attributes: u32,
}

const TOKEN_USER: u32 = 1;
const TOKEN_GROUPS: u32 = 2;
const TOKEN_PRIVILEGES: u32 = 3;
const TOKEN_INTEGRITY_LEVEL: u32 = 25;
const TOKEN_MANDATORY_POLICY: u32 = 18;
const SE_PRIVILEGE_ENABLED: u32 = 0x2;
const SE_GROUP_INTEGRITY: u32 = 0x0000_0020;

unsafe fn token_info(token: *mut c_void, class: u32) -> Vec<u64> {
    let mut len = 0u32;
    GetTokenInformation(token, class, ptr::null_mut(), 0, &mut len);
    assert!(len > 0, "GetTokenInformation size {class}");
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    assert_ne!(
        GetTokenInformation(token, class, buf.as_mut_ptr().cast(), len, &mut len),
        0,
        "GetTokenInformation {class}: {}",
        std::io::Error::last_os_error()
    );
    buf
}

unsafe fn sid_bytes(sid: *const c_void) -> Vec<u8> {
    std::slice::from_raw_parts(sid.cast::<u8>(), GetLengthSid(sid) as usize).to_vec()
}

unsafe fn sid_string(sid: *const c_void) -> String {
    let mut text = ptr::null_mut();
    assert_ne!(ConvertSidToStringSidW(sid, &mut text), 0);
    let mut n = 0;
    while *text.add(n) != 0 {
        n += 1;
    }
    let s = String::from_utf16_lossy(std::slice::from_raw_parts(text, n));
    LocalFree(text.cast());
    s
}

unsafe fn luid(name: &str) -> u64 {
    let mut out = 0u64;
    assert_ne!(
        LookupPrivilegeValueW(ptr::null(), wide(name).as_ptr(), &mut out),
        0
    );
    out
}

/// The explicit token, read from Windows' token, and the user's SDDL string.
unsafe fn explicit_token(token: *mut c_void) -> (Token, String) {
    // TOKEN_USER: SID_AND_ATTRIBUTES { PSID, DWORD }.
    let user_buf = token_info(token, TOKEN_USER);
    let user_sid = *(user_buf.as_ptr() as *const *const c_void);
    // TOKEN_GROUPS: DWORD count, then SID_AND_ATTRIBUTES[count] (pointer aligned).
    let groups_buf = token_info(token, TOKEN_GROUPS);
    let count = *(groups_buf.as_ptr() as *const u32) as usize;
    let entries = (groups_buf.as_ptr() as *const u8).add(8) as *const SidAndAttributes;
    let mut groups: Vec<(Vec<u8>, u32)> = (0..count)
        .map(|i| {
            let entry = &*entries.add(i);
            (sid_bytes(entry.sid), entry.attributes)
        })
        .collect();
    // TOKEN_INTEGRITY_LEVEL is a SID_AND_ATTRIBUTES; the token's integrity SID is
    // not in TOKEN_GROUPS, so carry it the way an explicit token does.
    let integrity_buf = token_info(token, TOKEN_INTEGRITY_LEVEL);
    let integrity_sid = *(integrity_buf.as_ptr() as *const *const c_void);
    groups.push((sid_bytes(integrity_sid), SE_GROUP_INTEGRITY));
    let policy_buf = token_info(token, TOKEN_MANDATORY_POLICY);
    let mandatory_policy = *(policy_buf.as_ptr() as *const u32);
    // TOKEN_PRIVILEGES: DWORD count, then LUID_AND_ATTRIBUTES[count] (12 bytes, packed at 4).
    let privileges_buf = token_info(token, TOKEN_PRIVILEGES);
    let base = privileges_buf.as_ptr() as *const u8;
    let pcount = *(base as *const u32) as usize;
    let (security, take) = (
        luid("SeSecurityPrivilege"),
        luid("SeTakeOwnershipPrivilege"),
    );
    let mut privileges = Privileges::default();
    for i in 0..pcount {
        let at = base.add(4 + i * 12);
        let id = ptr::read_unaligned(at as *const u64);
        let attributes = ptr::read_unaligned(at.add(8) as *const u32);
        if attributes & SE_PRIVILEGE_ENABLED != 0 {
            privileges.security |= id == security;
            privileges.take_ownership |= id == take;
        }
    }
    (
        Token {
            user: sid_bytes(user_sid),
            groups,
            mandatory_policy,
            privileges,
        },
        sid_string(user_sid),
    )
}

unsafe fn windows_access(sd: *const c_void, token: *mut c_void, asked: u32) -> Decision {
    let m = GenericMapping::FILE;
    let mapping = [m.read, m.write, m.execute, m.all];
    // Windows' AccessCheck refuses a generic bit with ERROR_GENERIC_NOT_MAPPED
    // (1360): the caller maps the generic rights first, exactly as
    // `access_check` does. The mapping handed to both is this crate's, so a
    // wrong FILE_GENERIC_* value still makes the two sides disagree.
    let mut desired = asked;
    MapGenericMask(&mut desired, &mapping);
    let mut privileges = [0u32; 16];
    let mut privileges_len = (privileges.len() * 4) as u32;
    let (mut granted, mut status) = (0u32, 0i32);
    assert_ne!(
        AccessCheckByType(
            sd,
            ptr::null_mut(),
            token,
            desired,
            ptr::null_mut(),
            0,
            &mapping,
            privileges.as_mut_ptr().cast(),
            &mut privileges_len,
            &mut granted,
            &mut status,
        ),
        0,
        "Windows AccessCheckByType desired {asked:#x} (mapped to {desired:#x}): {}",
        std::io::Error::last_os_error()
    );
    Decision {
        granted: if status != 0 { granted } else { 0 },
        allowed: status != 0,
    }
}

/// Every descriptor, every desired mask: our decision equals Windows'. The
/// cases cover ordered allow/deny, inherit-only ACEs, null and empty DACLs,
/// the owner's implicit rights and OWNER RIGHTS, generic mapping, groups as
/// this token holds them (enabled, deny-only or absent) and the privileges
/// AccessCheck consults. A negative control flips one Windows verdict's mask
/// and must disagree.
#[test]
fn our_decisions_match_windows_access_check_for_an_explicit_token() {
    unsafe {
        let mut process = ptr::null_mut();
        assert_ne!(
            OpenProcessToken(GetCurrentProcess(), 0x0002 | 0x0008, &mut process),
            0
        );
        let mut token = ptr::null_mut();
        assert_ne!(DuplicateToken(process, 2, &mut token), 0);
        CloseHandle(process);
        let (ours, me) = explicit_token(token);
        let other = "S-1-5-21-1586-3-3-1001";
        let descriptors = [
            format!("O:{other}G:SYD:(A;;0x3;;;WD)"),
            format!("O:{other}G:SYD:(D;;0x1;;;WD)(A;;0x3;;;WD)"),
            format!("O:{other}G:SYD:(A;;0x1;;;WD)(D;;0x1;;;WD)"),
            format!("O:{other}G:SYD:(A;IO;0x1;;;WD)(A;;0x2;;;{other})"),
            format!("O:{other}G:SYD:"),
            format!("O:{other}G:SYD:NO_ACCESS_CONTROL"),
            format!("O:{me}G:SYD:"),
            format!("O:{me}G:SYD:(A;;0x1;;;OW)"),
            format!("O:{other}G:SYD:(A;;FR;;;WD)"),
            format!("O:{other}G:SYD:(A;;0x3;;;BA)"),
            format!("O:{other}G:SYD:(D;;0x1;;;BA)(A;;0x3;;;WD)"),
            format!("O:{other}G:SYD:(A;;0x7;;;{me})(D;;0x2;;;AU)"),
            format!("O:{other}G:SYD:(A;;0x1;;;BU)(A;;0x2;;;SY)"),
        ];
        let desired = [
            0x1u32,
            0x2,
            0x3,
            0x4,
            0x2_0000,
            0x4_0000,
            0x8_0000,
            0x8000_0000,
            0x4000_0000,
            0x0200_0000,
        ];
        let mut compared = 0;
        for sddl in &descriptors {
            let text = wide(sddl);
            let mut sd = ptr::null_mut();
            let mut size = 0u32;
            assert_ne!(
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    text.as_ptr(),
                    1,
                    &mut sd,
                    &mut size
                ),
                0,
                "Windows SDDL {sddl}: {}",
                std::io::Error::last_os_error()
            );
            let bytes = std::slice::from_raw_parts(sd.cast::<u8>(), size as usize);
            let parsed = SecurityDescriptor::parse(bytes).expect("Windows-made descriptor parses");
            for &want in &desired {
                let windows = windows_access(sd, token, want);
                let decided = access_check(&parsed, &ours, want, &GenericMapping::FILE)
                    .unwrap_or_else(|e| panic!("{sddl} desired {want:#x}: {e}"));
                println!(
                    "{sddl}\t{want:#x}\twindows={:#x}/{}\tours={:#x}/{}",
                    windows.granted, windows.allowed, decided.granted, decided.allowed
                );
                assert_eq!(decided, windows, "{sddl} desired {want:#x}");
                compared += 1;
            }
            // Negative control: a decision for another mask is not this one's.
            let a = windows_access(sd, token, 0x1);
            let b = access_check(&parsed, &ours, 0x3, &GenericMapping::FILE).unwrap();
            if a.allowed && b.allowed {
                assert_ne!(
                    a, b,
                    "a control that cannot disagree proves nothing: {sddl}"
                );
            }
            LocalFree(sd);
        }
        assert_eq!(compared, descriptors.len() * desired.len());
        println!("access decisions compared with Windows: {compared}");
        CloseHandle(token);
    }
}

/// A descriptor edit is authorized for a supplied token exactly when Windows'
/// AccessCheckByType grants that token every right the edit needs (#1586,
/// ACCESS-04). The edits set the owner to the token's own user (always
/// assignable), the group, or the DACL; the descriptors decide WRITE_DAC and
/// WRITE_OWNER apart, through deny ACEs, the owner's implicit WRITE_DAC and
/// OWNER RIGHTS. A new owner the token does not hold is refused by name.
#[test]
fn edits_are_authorized_exactly_when_windows_grants_their_rights() {
    unsafe {
        let mut process = ptr::null_mut();
        assert_ne!(
            OpenProcessToken(GetCurrentProcess(), 0x0002 | 0x0008, &mut process),
            0
        );
        let mut token = ptr::null_mut();
        assert_ne!(DuplicateToken(process, 2, &mut token), 0);
        CloseHandle(process);
        let (ours, me) = explicit_token(token);
        let other = "S-1-5-21-1586-3-3-1001";
        let sy = vec![1u8, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        let descriptors = [
            format!("O:{other}G:SYD:(A;;WD;;;WD)"),
            format!("O:{other}G:SYD:(A;;WO;;;WD)"),
            format!("O:{other}G:SYD:(D;;WD;;;WD)(A;;0x000c0000;;;WD)"),
            format!("O:{other}G:SYD:(A;;0x000c0000;;;{me})(D;;WO;;;WD)"),
            format!("O:{me}G:SYD:"),
            format!("O:{me}G:SYD:(A;;RC;;;OW)"),
            format!("O:{other}G:SYD:"),
        ];
        let edit_lists: [Vec<Edit>; 4] = [
            vec![Edit::SetDaclProtected(true)],
            vec![Edit::SetGroup(sy.clone())],
            vec![Edit::SetOwner(ours.user.clone())],
            vec![Edit::SetGroup(sy.clone()), Edit::RemoveDaclAce { index: 0 }],
        ];
        let (mut compared, mut allowed, mut denied) = (0, 0, 0);
        for sddl in &descriptors {
            let text = wide(sddl);
            let mut sd = ptr::null_mut();
            let mut size = 0u32;
            assert_ne!(
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    text.as_ptr(),
                    1,
                    &mut sd,
                    &mut size
                ),
                0,
                "Windows SDDL {sddl}: {}",
                std::io::Error::last_os_error()
            );
            let bytes = std::slice::from_raw_parts(sd.cast::<u8>(), size as usize);
            let parsed = SecurityDescriptor::parse(bytes).expect("Windows-made descriptor parses");
            for edits in &edit_lists {
                let need = required_access(edits);
                let windows = windows_access(sd, token, need);
                let decided = authorize(&parsed, edits, &ours);
                println!(
                    "{sddl}\t{need:#x}\twindows={:#x}/{}\tours={decided:?}",
                    windows.granted, windows.allowed
                );
                if windows.allowed {
                    assert_eq!(decided, Ok(()), "{sddl} edits {edits:?}");
                    allowed += 1;
                } else {
                    assert!(
                        matches!(decided, Err(AuthorizeError::Denied { required, .. }) if required == need),
                        "{sddl} edits {edits:?}: Windows denies, ours {decided:?}"
                    );
                    denied += 1;
                }
                compared += 1;
            }
            // An owner the token does not hold is never assignable, even where
            // Windows grants WRITE_OWNER.
            if windows_access(sd, token, 0x8_0000).allowed {
                let foreign = vec![1u8, 1, 0, 0, 0, 0, 0, 5, 7, 0, 0, 0];
                assert_eq!(
                    authorize(&parsed, &[Edit::SetOwner(foreign)], &ours),
                    Err(AuthorizeError::OwnerNotAssignable { edit: 0 }),
                    "{sddl}"
                );
            }
            LocalFree(sd);
        }
        // Negative control: the cases must both allow and deny, or agreement proves nothing.
        assert!(
            allowed > 0 && denied > 0,
            "allowed {allowed}, denied {denied}"
        );
        assert_eq!(compared, descriptors.len() * edit_lists.len());
        println!("edit authorizations compared with Windows: {compared}");
        CloseHandle(token);
    }
}

/// An edited descriptor written to a volume through `$Secure` and read back
/// after the volume is closed and reopened is valid to Windows, and Windows'
/// AccessCheck on the reopened bytes decides as this crate does (#1586,
/// ACCESS-04). The inserted deny ACE refuses write data to the supplied token.
#[test]
fn an_edited_descriptors_volume_write_survives_close_reopen_and_windows_agrees() {
    use fs_ntfs::block_io::{BlockIo, PathIo};
    use fs_ntfs::descriptor_edit::{authorize, plan_io, write_io, Edit, ACCESS_DENIED};
    use fs_ntfs::mkfs::format_filesystem;
    use fs_ntfs::{read, sds, write};
    use std::fs::File;
    use std::path::Path;

    const VOLUME_SIZE: u64 = 16 * 1024 * 1024;
    let img =
        std::env::temp_dir().join(format!("fs_ntfs_edited_volume_{}.img", std::process::id()));
    let _ = std::fs::remove_file(&img);
    let file = File::create(&img).expect("create image");
    file.set_len(VOLUME_SIZE).expect("size image");
    drop(file);
    let mut io = PathIo::open_rw(Path::new(&img)).expect("open volume");
    format_filesystem(&mut io, VOLUME_SIZE, 4096, 1024, None, Some(1)).expect("format volume");
    write::create_file_io(&mut io, "/", "f").expect("create /f");
    write::write_at_io(&mut io, "/f", 0, b"kept").expect("write /f");
    let original = sds::file_descriptor_io(&mut io, "/f").expect("read /f descriptor");
    let before = SecurityDescriptor::parse(&original).expect("parse original");
    let owner = before
        .owner
        .expect("canonical descriptor has an owner")
        .as_bytes()
        .to_vec();
    let everyone = vec![1u8, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    let system = vec![1u8, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
    let edits = [
        Edit::InsertDaclAce {
            index: 0,
            ace_type: ACCESS_DENIED,
            flags: 0,
            mask: 0x2,
            sid: everyone,
        },
        Edit::SetDaclProtected(true),
        Edit::SetGroup(system),
    ];
    let supplied = Token {
        user: owner,
        groups: Vec::new(),
        mandatory_policy: 0,
        privileges: Privileges {
            security: false,
            take_ownership: true,
        },
    };
    assert_eq!(authorize(&before, &edits, &supplied), Ok(()));
    let plan = plan_io(&mut io, "/f", &edits).expect("plan edit");
    let id = write_io(&mut io, "/f", &plan).expect("write edited descriptor");
    <PathIo as BlockIo>::sync(&mut io).expect("sync volume");
    drop(io);

    let mut io = PathIo::open_ro(Path::new(&img)).expect("reopen volume");
    let reopened = sds::file_descriptor_io(&mut io, "/f").expect("read reopened descriptor");
    assert_eq!(reopened, plan.after(), "the reopened bytes are the preview");
    assert_eq!(
        write::read_security_id_io(&mut io, "/f").expect("read reopened security id"),
        Some(id)
    );
    let record = read::resolve_path(&mut io, "/f").expect("resolve /f");
    assert_eq!(
        read::read_attribute_value(&mut io, record, fs_ntfs::attr_io::AttrType::Data, None)
            .expect("read /f data"),
        b"kept"
    );

    unsafe {
        let bytes = reopened.as_ptr().cast::<c_void>();
        assert_ne!(
            IsValidSecurityDescriptor(bytes),
            0,
            "Windows refuses the reopened descriptor"
        );
        let mut process = ptr::null_mut();
        assert_ne!(
            OpenProcessToken(GetCurrentProcess(), 0x0002 | 0x0008, &mut process),
            0
        );
        let mut token = ptr::null_mut();
        assert_ne!(DuplicateToken(process, 2, &mut token), 0);
        CloseHandle(process);
        let (ours, _) = explicit_token(token);
        let parsed = SecurityDescriptor::parse(&reopened).expect("parse reopened descriptor");
        for asked in [0x2u32, 0x1, 0x3] {
            let windows = windows_access(bytes, token, asked);
            let decided = access_check(&parsed, &ours, asked, &GenericMapping::FILE)
                .expect("reopened AccessCheck");
            assert_eq!(
                decided, windows,
                "reopened descriptor decides {asked:#x} differently from Windows"
            );
            if asked == 0x2 {
                assert!(!windows.allowed, "the inserted deny ACE refuses write data");
            }
        }
        CloseHandle(token);
    }
    drop(io);
    std::fs::remove_file(&img).expect("remove image");
}

/// What Windows grants with `MAXIMUM_ALLOWED` against `sd`'s owner and group
/// and a DACL Windows builds itself: the first `keep` ACEs of `sd`'s DACL,
/// copied with GetAce/AddAce, then (when `allow_all`) an ACE allowing every
/// file right to Everyone.
unsafe fn granted_with_prefix(
    sd: *const c_void,
    token: *mut c_void,
    keep: usize,
    allow_all: bool,
) -> u32 {
    let (mut owner, mut group, mut dacl) = (ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
    let (mut d, mut present) = (0i32, 0i32);
    assert_ne!(GetSecurityDescriptorOwner(sd, &mut owner, &mut d), 0);
    assert_ne!(GetSecurityDescriptorGroup(sd, &mut group, &mut d), 0);
    assert_ne!(
        GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut d),
        0
    );
    assert!(present != 0 && !dacl.is_null(), "a prefix needs a DACL");
    let mut acl = vec![0u64; 1024];
    assert_ne!(InitializeAcl(acl.as_mut_ptr().cast(), 8192, 2), 0);
    for i in 0..keep {
        let mut ace = ptr::null_mut();
        assert_ne!(GetAce(dacl, i as u32, &mut ace), 0, "GetAce {i}");
        let len = u16::from_le_bytes([*ace.cast::<u8>().add(2), *ace.cast::<u8>().add(3)]);
        assert_ne!(
            AddAce(acl.as_mut_ptr().cast(), 2, u32::MAX, ace, len as u32),
            0,
            "AddAce {i}: {}",
            std::io::Error::last_os_error()
        );
    }
    let mut everyone = [1u8, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    if allow_all {
        assert_ne!(
            AddAccessAllowedAce(
                acl.as_mut_ptr().cast(),
                2,
                GenericMapping::FILE.all,
                everyone.as_mut_ptr().cast()
            ),
            0
        );
    }
    let mut absolute = [0u64; 8];
    let a = absolute.as_mut_ptr().cast();
    assert_ne!(InitializeSecurityDescriptor(a, 1), 0);
    assert_ne!(SetSecurityDescriptorOwner(a, owner, 0), 0);
    assert_ne!(SetSecurityDescriptorGroup(a, group, 0), 0);
    assert_ne!(
        SetSecurityDescriptorDacl(a, 1, acl.as_mut_ptr().cast(), 0),
        0
    );
    windows_access(a, token, 0x0200_0000).granted
}

/// Checks one explained right against Windows: whether it is granted, and
/// that the ACE named is the one that decides it.
unsafe fn windows_confirms(
    sd: *const c_void,
    token: *mut c_void,
    aces: usize,
    full: u32,
    e: RightExplanation,
) -> Result<(), String> {
    let r = e.right;
    let has = |g: u32| g & r != 0;
    if e.source.grants() != has(full) {
        return Err(format!(
            "{r:#x}: {:?} but Windows grants {full:#x}",
            e.source
        ));
    }
    match e.source {
        Source::Allow { ace_index } => {
            let i = ace_index as usize;
            if !has(granted_with_prefix(sd, token, i + 1, false))
                || has(granted_with_prefix(sd, token, i, false))
            {
                return Err(format!("{r:#x}: ACE {i} is not the allow that grants it"));
            }
        }
        Source::Deny { ace_index } => {
            let i = ace_index as usize;
            if has(granted_with_prefix(sd, token, i + 1, true))
                || !has(granted_with_prefix(sd, token, i, true))
            {
                return Err(format!("{r:#x}: ACE {i} is not the deny that refuses it"));
            }
        }
        Source::Unmatched => {
            if !has(granted_with_prefix(sd, token, aces, true)) {
                return Err(format!("{r:#x}: a deny refuses it, yet none was named"));
            }
        }
        Source::MandatoryLabel { .. } => {
            if !has(granted_with_prefix(sd, token, 0, false)) {
                return Err(format!(
                    "{r:#x}: a mandatory label refuses it, yet the DACL grants it"
                ));
            }
        }
        Source::Owner | Source::TakeOwnershipPrivilege | Source::SecurityPrivilege => {
            if !has(granted_with_prefix(sd, token, 0, false)) {
                return Err(format!(
                    "{r:#x}: {:?} grants nothing on an empty DACL",
                    e.source
                ));
            }
        }
        Source::NullDacl => {}
    }
    Ok(())
}

/// The effective policy `explain` names for each file right is the one that
/// decides it for Windows (#1586, ACCESS-04). Windows does not say which ACE
/// decided, so each named source is put to Windows on DACLs Windows builds:
/// an allow at index i grants the right with ACEs 0..=i and not with 0..i; a
/// deny at index i refuses it with ACEs 0..=i followed by an allow-all, and
/// stops refusing with 0..i; an unmatched right is granted once an allow-all
/// follows the whole DACL; the owner's rights hold on an empty DACL. A shifted
/// ACE index is a negative control and must be refused.
#[test]
fn explained_rights_name_the_entry_windows_decides_them_by() {
    unsafe {
        let mut process = ptr::null_mut();
        assert_ne!(
            OpenProcessToken(GetCurrentProcess(), 0x0002 | 0x0008, &mut process),
            0
        );
        let mut token = ptr::null_mut();
        assert_ne!(DuplicateToken(process, 2, &mut token), 0);
        CloseHandle(process);
        let (ours, me) = explicit_token(token);
        let other = "S-1-5-21-1586-3-3-1001";
        let descriptors = [
            format!("O:{other}G:SYD:(D;;0x1;;;WD)(A;;0x3;;;WD)(A;;0x4;;;{other})"),
            format!("O:{other}G:SYD:(A;IO;0x1;;;WD)(A;;0x1;;;WD)(D;;0x3;;;WD)"),
            format!("O:{other}G:SYD:(D;;0x1;;;BA)(A;;0x7;;;WD)"),
            format!("O:{me}G:SYD:(D;;WD;;;WD)(A;;FA;;;{me})"),
            format!("O:{other}G:SYD:(A;;0x7;;;{me})(D;;0x2;;;AU)(A;;FA;;;WD)"),
            format!("O:{other}G:SYD:NO_ACCESS_CONTROL"),
            format!("O:{other}G:SYD:(A;;FR;;;BU)(A;;FW;;;SY)(D;;SD;;;WD)"),
            format!("O:{me}G:SYD:"),
        ];
        let (mut compared, mut seen) = (0, [false; 4]);
        for sddl in &descriptors {
            let text = wide(sddl);
            let mut sd = ptr::null_mut();
            let mut size = 0u32;
            assert_ne!(
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    text.as_ptr(),
                    1,
                    &mut sd,
                    &mut size
                ),
                0,
                "Windows SDDL {sddl}: {}",
                std::io::Error::last_os_error()
            );
            let bytes = std::slice::from_raw_parts(sd.cast::<u8>(), size as usize);
            let parsed = SecurityDescriptor::parse(bytes).expect("Windows-made descriptor parses");
            let aces = parsed.dacl_state().acl().map_or(0, |a| a.aces().count());
            let full = windows_access(sd, token, 0x0200_0000).granted;
            let explained = explain(&parsed, &ours, 0x0200_0000, &GenericMapping::FILE)
                .unwrap_or_else(|e| panic!("{sddl}: {e}"));
            assert_eq!(
                explained.iter().fold(0, |m, e| m | e.right),
                GenericMapping::FILE.all,
                "{sddl}: every file right is explained"
            );
            for &e in &explained {
                println!("{sddl}\t{:#x}\t{:?}\twindows={full:#x}", e.right, e.source);
                if let Err(why) = windows_confirms(sd, token, aces, full, e) {
                    panic!("{sddl}: {why}");
                }
                match e.source {
                    Source::Allow { .. } => seen[0] = true,
                    Source::Deny { .. } => seen[1] = true,
                    Source::Unmatched => seen[2] = true,
                    Source::Owner => seen[3] = true,
                    _ => {}
                }
                compared += 1;
                // Negative control: the neighbouring ACE is not the one that decides.
                let shifted = match e.source {
                    Source::Allow { ace_index } => Some(Source::Allow {
                        ace_index: ace_index + 1,
                    }),
                    Source::Deny { ace_index } => Some(Source::Deny {
                        ace_index: ace_index + 1,
                    }),
                    _ => None,
                };
                if let Some(source) = shifted {
                    if (source_index(source) as usize) < aces {
                        let wrong = RightExplanation { source, ..e };
                        assert!(
                            windows_confirms(sd, token, aces, full, wrong).is_err(),
                            "{sddl}: a shifted index {wrong:?} was confirmed"
                        );
                    }
                }
            }
            LocalFree(sd);
        }
        assert_eq!(
            seen, [true; 4],
            "allow, deny, unmatched and owner all occur"
        );
        println!("effective policy explanations compared with Windows: {compared}");
        CloseHandle(token);
    }
}

fn token_integrity_rid(token: &Token) -> u32 {
    token
        .groups
        .iter()
        .find_map(|(sid, _)| {
            (sid.len() == 12 && sid[2..8] == [0, 0, 0, 0, 0, 16])
                .then(|| u32::from_le_bytes([sid[8], sid[9], sid[10], sid[11]]))
        })
        .expect("explicit token carries its integrity level SID")
}

/// Mandatory integrity labels and inherit-only labels on descriptors Windows
/// authors from SDDL decide exactly as `access_check` does.
#[test]
fn labelled_descriptors_match_windows_access_check() {
    unsafe {
        let mut process = ptr::null_mut();
        assert_ne!(
            OpenProcessToken(GetCurrentProcess(), 0x0002 | 0x0008, &mut process),
            0
        );
        let mut token = ptr::null_mut();
        assert_ne!(DuplicateToken(process, 2, &mut token), 0);
        CloseHandle(process);
        let (ours, me) = explicit_token(token);
        let rid = token_integrity_rid(&ours);
        let high = format!("S-1-16-{}", rid + 0x1000);
        let low = format!("S-1-16-{}", rid.saturating_sub(0x1000));
        let other = "S-1-5-21-1586-3-3-1001";
        let descriptors = [
            format!("O:{other}G:SYD:(A;;0x27;;;WD)"),
            format!("O:{other}G:SYD:(A;;0x27;;;WD)S:(ML;;NW;;;S-1-16-{rid})"),
            format!("O:{other}G:SYD:(A;;0x27;;;WD)S:(ML;;NW;;;{low})"),
            format!("O:{other}G:SYD:(A;;0x27;;;WD)S:(ML;;NW;;;{high})"),
            format!("O:{other}G:SYD:(A;;0x27;;;WD)S:(ML;;NR;;;{high})"),
            format!("O:{other}G:SYD:(A;;0x27;;;WD)S:(ML;;NX;;;{high})"),
            format!("O:{other}G:SYD:NO_ACCESS_CONTROLS:(ML;;NW;;;{high})"),
            format!("O:{other}G:SYD:(A;;0x27;;;WD)S:(ML;IO;NW;;;{high})"),
            format!("O:{other}G:SYD:(D;;0x2;;;WD)(A;;0x27;;;WD)S:(ML;;NW;;;{high})"),
            format!("O:{me}G:SYD:(A;;0x20000;;;OW)(A;;0x27;;;WD)S:(ML;;NR;;;{high})"),
        ];
        let desired = [0x1u32, 0x2, 0x3, 0x4, 0x20, 0x0200_0000];
        let (mut compared, mut allowed, mut denied) = (0, 0, 0);
        for (i, sddl) in descriptors.iter().enumerate() {
            let text = wide(sddl);
            let mut sd = ptr::null_mut();
            let mut size = 0u32;
            assert_ne!(
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    text.as_ptr(),
                    1,
                    &mut sd,
                    &mut size
                ),
                0,
                "Windows SDDL {sddl}: {}",
                std::io::Error::last_os_error()
            );
            let bytes = std::slice::from_raw_parts(sd.cast::<u8>(), size as usize);
            let parsed = SecurityDescriptor::parse(bytes).expect("Windows-made descriptor parses");
            for &want in &desired {
                let windows = windows_access(sd, token, want);
                let decided = access_check(&parsed, &ours, want, &GenericMapping::FILE)
                    .unwrap_or_else(|e| panic!("{sddl} desired {want:#x}: {e}"));
                assert_eq!(decided, windows, "{sddl} desired {want:#x}");
                if i == 3 && want == 0x2 {
                    assert!(!windows.allowed, "the high label refuses write up");
                }
                if i == 0 && want == 0x3 {
                    assert!(windows.allowed, "an unlabelled object is medium");
                }
                if windows.allowed {
                    allowed += 1;
                } else {
                    denied += 1;
                }
                compared += 1;
            }
            LocalFree(sd);
        }
        assert!(
            allowed > 0 && denied > 0,
            "allowed {allowed}, denied {denied}"
        );
        assert_eq!(compared, descriptors.len() * desired.len());
        println!();
        println!("labelled access decisions compared with Windows: {compared}");
        CloseHandle(token);
    }
}

/// A descriptor derived from a parent's inheritable ACEs is accepted by
/// Windows and decided by Windows' AccessCheckByType as `access_check` decides
/// it; Windows-authored inherited ACEs (ID, inherit-only) are graded too.
#[test]
fn inherited_descriptors_match_windows_access_check() {
    unsafe {
        let mut process = ptr::null_mut();
        assert_ne!(
            OpenProcessToken(GetCurrentProcess(), 0x0002 | 0x0008, &mut process),
            0
        );
        let mut token = ptr::null_mut();
        assert_ne!(DuplicateToken(process, 2, &mut token), 0);
        CloseHandle(process);
        let (ours, _me) = explicit_token(token);
        let rid = token_integrity_rid(&ours);
        let high = format!("S-1-16-{}", rid + 0x1000);
        let other = "S-1-5-21-1586-3-3-1001";
        let sy = vec![1u8, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        let parents = [
            format!("O:{other}G:SYD:(D;OI;0x2;;;WD)(A;OICI;GR;;;WD)(A;CI;0x4;;;SY)(A;IO;0x8;;;WD)"),
            format!("O:{other}G:SYD:(A;OICI;FR;;;CO)(A;OICI;GW;;;WD)(D;CI;0x1;;;WD)"),
        ];
        let mut descriptors = Vec::new();
        for sddl in &parents {
            let text = wide(sddl);
            let mut sd = ptr::null_mut();
            let mut size = 0u32;
            assert_ne!(
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    text.as_ptr(),
                    1,
                    &mut sd,
                    &mut size
                ),
                0,
                "Windows SDDL {sddl}: {}",
                std::io::Error::last_os_error()
            );
            let bytes = std::slice::from_raw_parts(sd.cast::<u8>(), size as usize);
            let parent = SecurityDescriptor::parse(bytes).expect("parent parses");
            for object in [NewObject::File, NewObject::Directory] {
                let bytes = created_descriptor(
                    &parent,
                    None,
                    object,
                    &ours.user,
                    &sy,
                    &GenericMapping::FILE,
                )
                .unwrap_or_else(|e| panic!("{sddl} {object:?}: {e}"));
                descriptors.push((format!("{sddl} {object:?}"), bytes));
            }
            LocalFree(sd);
        }
        for sddl in [
            format!(
                "O:{other}G:SYD:AI(D;ID;0x2;;;WD)(A;ID;0x1;;;WD)(A;IDIO;0x4;;;WD)(A;ID;0x8;;;WD)"
            ),
            format!("O:{other}G:SYD:AI(A;ID;0x27;;;WD)S:(ML;;NW;;;{high})"),
        ] {
            let text = wide(&sddl);
            let mut sd = ptr::null_mut();
            let mut size = 0u32;
            assert_ne!(
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    text.as_ptr(),
                    1,
                    &mut sd,
                    &mut size
                ),
                0,
                "Windows SDDL {sddl}: {}",
                std::io::Error::last_os_error()
            );
            let bytes = std::slice::from_raw_parts(sd.cast::<u8>(), size as usize).to_vec();
            LocalFree(sd);
            descriptors.push((sddl, bytes));
        }
        let desired = [0x1u32, 0x2, 0x4, 0x8, 0x20, 0x3, 0x100, 0x0200_0000];
        let (mut compared, mut allowed, mut denied) = (0, 0, 0);
        for (sddl, bytes) in &descriptors {
            let pointer = bytes.as_ptr().cast::<c_void>();
            assert_ne!(
                IsValidSecurityDescriptor(pointer),
                0,
                "Windows refuses {sddl}"
            );
            let parsed = SecurityDescriptor::parse(bytes).expect("descriptor parses");
            for &want in &desired {
                let windows = windows_access(pointer, token, want);
                let decided = access_check(&parsed, &ours, want, &GenericMapping::FILE)
                    .unwrap_or_else(|e| panic!("{sddl} desired {want:#x}: {e}"));
                assert_eq!(decided, windows, "{sddl} desired {want:#x}");
                if windows.allowed {
                    allowed += 1;
                } else {
                    denied += 1;
                }
                compared += 1;
            }
        }
        assert!(
            allowed > 0 && denied > 0,
            "allowed {allowed}, denied {denied}"
        );
        assert_eq!(compared, descriptors.len() * desired.len());
        println!();
        println!("inherited access decisions compared with Windows: {compared}");
        CloseHandle(token);
    }
}

fn source_index(source: Source) -> u16 {
    match source {
        Source::Allow { ace_index } | Source::Deny { ace_index } => ace_index,
        Source::MandatoryLabel { ace_index } => ace_index,
        _ => 0,
    }
}
