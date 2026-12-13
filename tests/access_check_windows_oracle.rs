//! Windows' own AccessCheckByType grades `fs_ntfs::access_check` (#1586,
//! ACCESS-03). The token is an impersonation copy of this process's token,
//! read back through GetTokenInformation into an explicit `Token`; Windows
//! authors every descriptor from SDDL. Neither side builds the other's input.
//! Run on Windows: cargo test --test main -- access_check_windows_oracle::.
#![cfg(windows)]

use fs_ntfs::access_check::{access_check, Decision, GenericMapping, Privileges, Token};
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
const SE_PRIVILEGE_ENABLED: u32 = 0x2;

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
    let groups = (0..count)
        .map(|i| {
            let entry = &*entries.add(i);
            (sid_bytes(entry.sid), entry.attributes)
        })
        .collect();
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
