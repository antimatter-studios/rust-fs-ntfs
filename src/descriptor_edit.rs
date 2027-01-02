//! Edits to a self-relative security descriptor that keep every unrelated byte.
//!
//! An edit is planned against the bytes read now, checked, and applied only to
//! those same bytes: [`EditPlan::apply`] re-reads nothing itself, it is handed
//! what the caller re-read and refuses [`EditError::Stale`] when that differs
//! from what the plan saw. The plan's result is parsed back, and everything the
//! edits did not name (the SACL, every other ACE, the raw control bits other
//! than the ones edited, the layout and the tail) must decode exactly as before,
//! or the plan is refused.
//!
//! Supported edits: owner, group, DACL protection, and inserting or removing an
//! access-allowed or access-denied ACE at an index of a present DACL. Anything
//! else (an ACE of another kind, a null or absent DACL, a malformed SID) is
//! refused with the reason named, and the input is not changed.

use crate::access_check;
use crate::block_io::BlockIo;
use crate::security_descriptor::{
    AceBody, DecodeError, DescriptorParts, OwnedAce, OwnedAcl, SecurityDescriptor,
};

/// `SE_DACL_PROTECTED`.
pub const DACL_PROTECTED: u16 = 0x1000;
/// `ACCESS_ALLOWED_ACE_TYPE`.
pub const ACCESS_ALLOWED: u8 = 0;
/// `ACCESS_DENIED_ACE_TYPE`.
pub const ACCESS_DENIED: u8 = 1;
/// ACE flags an inserted allow/deny ACE may carry: the inheritance flags,
/// `INHERITED_ACE` and none of the audit flags.
pub const SUPPORTED_ACE_FLAGS: u8 = 0x1f;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Edit {
    /// Replace the owner SID (bytes of a valid SID).
    SetOwner(Vec<u8>),
    /// Replace the group SID (bytes of a valid SID).
    SetGroup(Vec<u8>),
    /// Set or clear `SE_DACL_PROTECTED`.
    SetDaclProtected(bool),
    /// Insert an allow or deny ACE so that it becomes ACE `index` of the DACL.
    InsertDaclAce {
        index: usize,
        ace_type: u8,
        flags: u8,
        mask: u32,
        sid: Vec<u8>,
    },
    /// Remove ACE `index` of the DACL; only an allow or deny ACE is removed.
    RemoveDaclAce { index: usize },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditError {
    /// The input descriptor does not decode.
    Decode(DecodeError),
    /// Edit `edit` names SID bytes that are not one valid SID.
    InvalidSid { edit: usize },
    /// Edit `edit` needs a present, non-null DACL.
    NoDacl { edit: usize },
    /// Edit `edit` names an ACE index past the DACL's `count` ACEs.
    IndexOutOfRange {
        edit: usize,
        index: usize,
        count: usize,
    },
    /// Edit `edit` names an ACE kind or flags this module does not edit.
    UnsupportedAce {
        edit: usize,
        ace_type: u8,
        flags: u8,
    },
    /// The result would not fit a descriptor or did not read back as planned.
    NotRepresentable,
    /// The bytes handed to [`EditPlan::apply`] are not the ones planned against.
    Stale,
}

/// A checked edit: the bytes it was planned against and the bytes it writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditPlan {
    before: Vec<u8>,
    after: Vec<u8>,
}

impl EditPlan {
    /// The descriptor the plan was made from, byte for byte.
    pub fn before(&self) -> &[u8] {
        &self.before
    }

    /// The descriptor the plan writes, byte for byte (a preview).
    pub fn after(&self) -> &[u8] {
        &self.after
    }

    /// The planned bytes, if `current` (re-read by the caller just before
    /// writing) is exactly what the plan was made from; otherwise `Stale`.
    pub fn apply(&self, current: &[u8]) -> Result<&[u8], EditError> {
        if current == self.before.as_slice() {
            Ok(&self.after)
        } else {
            Err(EditError::Stale)
        }
    }
}

/// The rights Windows requires to write `edits`: `WRITE_OWNER` for an owner
/// or group change, `WRITE_DAC` for any change to the DACL or its protection.
pub fn required_access(edits: &[Edit]) -> u32 {
    edits.iter().fold(0, |need, edit| {
        need | match edit {
            Edit::SetOwner(_) | Edit::SetGroup(_) => access_check::WRITE_OWNER,
            Edit::SetDaclProtected(_) | Edit::InsertDaclAce { .. } | Edit::RemoveDaclAce { .. } => {
                access_check::WRITE_DAC
            }
        }
    })
}

/// Why a token may not make an edit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizeError {
    /// The descriptor the edit is made against takes no decision.
    Access(access_check::AccessError),
    /// The token is not granted every right in `required`; `granted` is what
    /// `AccessCheck` grants it of those.
    Denied { required: u32, granted: u32 },
    /// Edit `edit` names an owner the token may not assign: neither its user
    /// nor one of its groups with `SE_GROUP_OWNER` that is not deny-only.
    OwnerNotAssignable { edit: usize },
}

/// `SE_GROUP_OWNER`: a group the token may name as an owner.
pub const SE_GROUP_OWNER: u32 = 0x0000_0008;

/// Decides whether `token` may write `edits` to the object whose descriptor
/// is `current`, as Windows decides it: the rights from [`required_access`]
/// are asked of `AccessCheck` against `current`, and a new owner must be one
/// the token may assign. Nothing is planned or written.
pub fn authorize(
    current: &SecurityDescriptor<'_>,
    edits: &[Edit],
    token: &access_check::Token,
) -> Result<(), AuthorizeError> {
    let required = required_access(edits);
    let decision = access_check::access_check(
        current,
        token,
        required,
        &access_check::GenericMapping::FILE,
    )
    .map_err(AuthorizeError::Access)?;
    if !decision.allowed {
        return Err(AuthorizeError::Denied {
            required,
            granted: decision.granted & required,
        });
    }
    for (i, edit) in edits.iter().enumerate() {
        if let Edit::SetOwner(sid) = edit {
            let assignable = *sid == token.user
                || token.groups.iter().any(|(g, attrs)| {
                    g == sid
                        && attrs & SE_GROUP_OWNER != 0
                        && attrs & access_check::SE_GROUP_USE_FOR_DENY_ONLY == 0
                });
            if !assignable {
                return Err(AuthorizeError::OwnerNotAssignable { edit: i });
            }
        }
    }
    Ok(())
}

/// Why an edit could not be planned from, or written to, a volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VolumeEditError {
    /// The edit itself was refused; nothing was written.
    Edit(EditError),
    /// Reading or writing the volume failed.
    Io(crate::error::Error),
    /// The file carries its own `$SECURITY_DESCRIPTOR` attribute, which
    /// Windows reads instead of `$Secure`; writing through `$Secure` would
    /// not change the descriptor Windows sees.
    OwnDescriptor,
}

/// Plans `edits` against the descriptor `file_path` resolves to on the volume
/// `io`, as Windows reads it: the file's own `$SECURITY_DESCRIPTOR` when it
/// has one, else its security id's verified `$Secure:$SDS` entry. Nothing is
/// written.
pub fn plan_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    edits: &[Edit],
) -> Result<EditPlan, VolumeEditError> {
    let current = crate::sds::file_descriptor_io(io, file_path).map_err(VolumeEditError::Io)?;
    plan(&current, edits).map_err(VolumeEditError::Edit)
}

/// Writes the descriptor `planned` produces to `file_path` through `$Secure`:
/// the file's descriptor is re-read, [`EditPlan::apply`] refuses `Stale` when
/// it is not the bytes the plan was made from, the edited descriptor is added
/// with [`crate::sds::add_io`] (reusing an identical entry or appending a
/// mirrored one indexed in `$SII` and `$SDH`), and the file's
/// `$STANDARD_INFORMATION` security id points at it. Returns the security id.
pub fn write_io<T: BlockIo + ?Sized>(
    io: &mut T,
    file_path: &str,
    planned: &EditPlan,
) -> Result<u32, VolumeEditError> {
    let current = crate::sds::file_descriptor_io(io, file_path).map_err(VolumeEditError::Io)?;
    let after = planned.apply(&current).map_err(VolumeEditError::Edit)?;
    // Refuse what cannot take the new id before adding anything to $Secure.
    let record = crate::read::resolve_path(io, file_path).map_err(VolumeEditError::Io)?;
    crate::write::refuse_metafile_io(io, record, &format!("edit_security_descriptor {file_path}"))
        .map_err(VolumeEditError::Io)?;
    if crate::read::read_attribute_value_if_present(
        io,
        record,
        crate::attr_io::AttrType::SecurityDescriptor,
        None,
    )
    .map_err(VolumeEditError::Io)?
    .is_some()
    {
        return Err(VolumeEditError::OwnDescriptor);
    }
    if crate::write::read_security_id_io(io, file_path)
        .map_err(VolumeEditError::Io)?
        .is_none()
    {
        return Err(VolumeEditError::Io(crate::error::Error::io(format!(
            "{file_path}: $STANDARD_INFORMATION too small for security_id"
        ))));
    }
    let identity_of = |bytes: &[u8]| {
        SecurityDescriptor::parse(bytes).ok().map(|sd| {
            (
                sd.owner.map(|sid| sid.as_bytes().to_vec()),
                sd.group.map(|sid| sid.as_bytes().to_vec()),
            )
        })
    };
    let old_identity = identity_of(&current);
    let new_identity = identity_of(after);
    let old_owner = old_identity.as_ref().and_then(|(owner, _)| owner.clone());
    let new_owner = new_identity.as_ref().and_then(|(owner, _)| owner.clone());
    let ownership_changed = old_identity != new_identity;
    if ownership_changed {
        // The set-ID strip parses the file's WSL attributes; refuse malformed
        // ones before adding a descriptor to `$Secure`, so a refusal leaves
        // the volume unchanged.
        crate::write::read_unix_metadata_io(io, file_path).map_err(VolumeEditError::Io)?;
    }
    let quota_change = match &new_owner {
        Some(new) if old_owner.as_deref() != Some(new.as_slice()) => {
            crate::write::plan_quota_owner_change_io(io, file_path, new)
                .map_err(VolumeEditError::Io)?
        }
        _ => None,
    };
    let id = crate::sds::add_io(io, after).map_err(VolumeEditError::Io)?;
    if ownership_changed {
        crate::write::set_security_id_stripping_set_id_io(io, file_path, id)
            .map_err(VolumeEditError::Io)?;
    } else {
        crate::write::set_security_id_io(io, file_path, id).map_err(VolumeEditError::Io)?;
    }
    if let (Some(change), Some(new)) = (quota_change, new_owner) {
        crate::write::apply_quota_owner_change_io(io, change, &new).map_err(VolumeEditError::Io)?;
    }
    Ok(id)
}

fn valid_sid(bytes: &[u8]) -> bool {
    bytes.len() >= 8
        && bytes[0] == 1
        && bytes[1] <= 15
        && bytes.len() == 8 + 4 * usize::from(bytes[1])
}

fn is_allow_or_deny(ace: &OwnedAce) -> bool {
    matches!(ace.ace_type, ACCESS_ALLOWED | ACCESS_DENIED)
        && matches!(ace.body, AceBody::Fields { .. })
}

fn dacl_mut(parts: &mut DescriptorParts, edit: usize) -> Result<&mut OwnedAcl, EditError> {
    parts.dacl.as_mut().ok_or(EditError::NoDacl { edit })
}

/// Plans `edits`, applied in order, against the descriptor `current`.
pub fn plan(current: &[u8], edits: &[Edit]) -> Result<EditPlan, EditError> {
    let sd = SecurityDescriptor::parse(current).map_err(EditError::Decode)?;
    let original = DescriptorParts::from_descriptor(&sd);
    let mut parts = original.clone();
    for (i, edit) in edits.iter().enumerate() {
        match edit {
            Edit::SetOwner(sid) | Edit::SetGroup(sid) => {
                if !valid_sid(sid) {
                    return Err(EditError::InvalidSid { edit: i });
                }
                if matches!(edit, Edit::SetOwner(_)) {
                    parts.owner = Some(sid.clone());
                } else {
                    parts.group = Some(sid.clone());
                }
            }
            Edit::SetDaclProtected(on) => {
                if *on {
                    parts.control |= DACL_PROTECTED;
                } else {
                    parts.control &= !DACL_PROTECTED;
                }
            }
            Edit::InsertDaclAce {
                index,
                ace_type,
                flags,
                mask,
                sid,
            } => {
                if !matches!(*ace_type, ACCESS_ALLOWED | ACCESS_DENIED)
                    || flags & !SUPPORTED_ACE_FLAGS != 0
                {
                    return Err(EditError::UnsupportedAce {
                        edit: i,
                        ace_type: *ace_type,
                        flags: *flags,
                    });
                }
                if !valid_sid(sid) {
                    return Err(EditError::InvalidSid { edit: i });
                }
                let dacl = dacl_mut(&mut parts, i)?;
                let count = dacl.aces.len();
                if *index > count {
                    return Err(EditError::IndexOutOfRange {
                        edit: i,
                        index: *index,
                        count,
                    });
                }
                dacl.aces.insert(
                    *index,
                    OwnedAce {
                        ace_type: *ace_type,
                        flags: *flags,
                        body: AceBody::Fields {
                            mask: *mask,
                            object_flags: None,
                            object_type: None,
                            inherited_object_type: None,
                            sid: sid.clone(),
                            trailing: Vec::new(),
                        },
                    },
                );
            }
            Edit::RemoveDaclAce { index } => {
                let dacl = dacl_mut(&mut parts, i)?;
                let count = dacl.aces.len();
                let Some(ace) = dacl.aces.get(*index) else {
                    return Err(EditError::IndexOutOfRange {
                        edit: i,
                        index: *index,
                        count,
                    });
                };
                if !is_allow_or_deny(ace) {
                    return Err(EditError::UnsupportedAce {
                        edit: i,
                        ace_type: ace.ace_type,
                        flags: ace.flags,
                    });
                }
                dacl.aces.remove(*index);
            }
        }
    }
    let after = parts.encode();
    verify(&original, &parts, &after)?;
    Ok(EditPlan {
        before: current.to_vec(),
        after,
    })
}

/// The written bytes decode to exactly the edited parts: the edits landed and
/// nothing else moved. A size past 65535 in any ACE, ACL or the descriptor
/// does not decode, so it is refused here.
fn verify(
    original: &DescriptorParts,
    edited: &DescriptorParts,
    after: &[u8],
) -> Result<(), EditError> {
    let sd = SecurityDescriptor::parse(after).map_err(|_| EditError::NotRepresentable)?;
    let read = DescriptorParts::from_descriptor(&sd);
    let same = read.revision == edited.revision
        && read.resource_manager_control == edited.resource_manager_control
        && read.control == edited.control
        && read.owner == edited.owner
        && read.group == edited.group
        && read.sacl == edited.sacl
        && read.dacl == edited.dacl
        && read.tail == edited.tail
        && read.sacl == original.sacl
        && read.control & !DACL_PROTECTED == original.control & !DACL_PROTECTED;
    if same {
        Ok(())
    } else {
        Err(EditError::NotRepresentable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WD: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    const SY: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
    const AU: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0];
    const BA: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];

    fn ace(ace_type: u8, flags: u8, mask: u32, sid: &[u8]) -> Vec<u8> {
        let size = (8 + sid.len()) as u16;
        let mut out = vec![ace_type, flags];
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&mask.to_le_bytes());
        out.extend_from_slice(sid);
        out
    }

    fn acl(aces: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = aces.concat();
        let mut out = vec![2, 0];
        out.extend_from_slice(&((8 + body.len()) as u16).to_le_bytes());
        out.extend_from_slice(&(aces.len() as u16).to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&body);
        out
    }

    /// Owner SY, group BA, a SACL with one audit ACE and a callback ACE kept
    /// raw, and a DACL: allow SY, an unknown kind 0x42, deny WD.
    fn descriptor() -> Vec<u8> {
        let mut audit_callback = ace(0x0d, 0x40, 0x0012_0089, &WD);
        audit_callback.extend_from_slice(b"artx");
        let len = audit_callback.len() as u16;
        audit_callback[2..4].copy_from_slice(&len.to_le_bytes());
        let sacl = acl(&[ace(2, 0x80, 0x0012_0089, &WD), audit_callback]);
        let mut unknown = vec![0x42, 0x03, 12, 0];
        unknown.extend_from_slice(&[9, 8, 7, 6, 5, 4, 3, 2]);
        let dacl = acl(&[ace(0, 0x03, 0x001f_01ff, &SY), unknown, ace(1, 0, 1, &WD)]);
        let control: u16 = 0x8000 | 0x1000 | 0x0400 | 0x0010 | 0x0004 | 0x0800;
        let mut out = vec![1, 0];
        out.extend_from_slice(&control.to_le_bytes());
        let sacl_at = 20u32;
        let dacl_at = sacl_at + sacl.len() as u32;
        let owner_at = dacl_at + dacl.len() as u32;
        let group_at = owner_at + SY.len() as u32;
        for at in [owner_at, group_at, sacl_at, dacl_at] {
            out.extend_from_slice(&at.to_le_bytes());
        }
        out.extend_from_slice(&sacl);
        out.extend_from_slice(&dacl);
        out.extend_from_slice(&SY);
        out.extend_from_slice(&BA);
        out
    }

    fn parts(bytes: &[u8]) -> DescriptorParts {
        DescriptorParts::from_descriptor(&SecurityDescriptor::parse(bytes).unwrap())
    }

    #[test]
    fn an_inserted_ace_lands_at_its_index_and_every_other_byte_is_kept() {
        let before = descriptor();
        let edit = Edit::InsertDaclAce {
            index: 1,
            ace_type: ACCESS_DENIED,
            flags: 0x02,
            mask: 0x0002_0000,
            sid: AU.to_vec(),
        };
        let plan = plan(&before, &[edit]).expect("plan");
        assert_eq!(plan.before(), before.as_slice());
        let (old, new) = (parts(&before), parts(plan.after()));
        assert_eq!(new.sacl, old.sacl);
        assert_eq!(new.owner, old.owner);
        assert_eq!(new.group, old.group);
        assert_eq!(new.control, old.control);
        let (od, nd) = (old.dacl.unwrap(), new.dacl.unwrap());
        assert_eq!(nd.aces.len(), 4);
        assert_eq!(nd.aces[0], od.aces[0]);
        assert_eq!(nd.aces[2], od.aces[1], "the unknown ACE is kept exactly");
        assert_eq!(nd.aces[3], od.aces[2]);
        assert_eq!(nd.aces[1].encode(), ace(1, 0x02, 0x0002_0000, &AU));
        // The SACL's bytes are unchanged in the written descriptor.
        let sacl = old.sacl.unwrap().encode();
        assert!(plan.after().windows(sacl.len()).any(|w| w == sacl));
    }

    #[test]
    fn owner_group_and_protection_change_alone() {
        let before = descriptor();
        let edits = [
            Edit::SetOwner(BA.to_vec()),
            Edit::SetGroup(SY.to_vec()),
            Edit::SetDaclProtected(false),
        ];
        let plan = plan(&before, &edits).expect("plan");
        let (old, new) = (parts(&before), parts(plan.after()));
        assert_eq!(new.owner.as_deref(), Some(&BA[..]));
        assert_eq!(new.group.as_deref(), Some(&SY[..]));
        assert_eq!(new.control, old.control & !DACL_PROTECTED);
        assert_eq!((new.sacl, new.dacl), (old.sacl, old.dacl));
        let back = super::plan(plan.after(), &[Edit::SetDaclProtected(true)]).unwrap();
        assert_eq!(parts(back.after()).control, old.control);
    }

    #[test]
    fn removing_an_allow_ace_keeps_the_others_and_unknown_kinds_are_refused() {
        let before = descriptor();
        let plan = plan(&before, &[Edit::RemoveDaclAce { index: 0 }]).expect("plan");
        let (old, new) = (parts(&before), parts(plan.after()));
        assert_eq!(new.dacl.unwrap().aces, old.dacl.unwrap().aces[1..].to_vec());
        assert_eq!(
            super::plan(&before, &[Edit::RemoveDaclAce { index: 1 }]),
            Err(EditError::UnsupportedAce {
                edit: 0,
                ace_type: 0x42,
                flags: 0x03
            })
        );
    }

    #[test]
    fn unsupported_or_malformed_edits_are_refused_by_name() {
        let before = descriptor();
        let insert = |index, ace_type, flags, sid: &[u8]| Edit::InsertDaclAce {
            index,
            ace_type,
            flags,
            mask: 1,
            sid: sid.to_vec(),
        };
        assert_eq!(
            plan(
                &before,
                &[Edit::SetDaclProtected(true), insert(4, 0, 0, &WD)]
            ),
            Err(EditError::IndexOutOfRange {
                edit: 1,
                index: 4,
                count: 3
            })
        );
        assert_eq!(
            plan(&before, &[insert(0, 2, 0, &WD)]),
            Err(EditError::UnsupportedAce {
                edit: 0,
                ace_type: 2,
                flags: 0
            })
        );
        assert_eq!(
            plan(&before, &[insert(0, 0, 0x40, &WD)]),
            Err(EditError::UnsupportedAce {
                edit: 0,
                ace_type: 0,
                flags: 0x40
            })
        );
        assert_eq!(
            plan(&before, &[insert(0, 0, 0, &WD[..11])]),
            Err(EditError::InvalidSid { edit: 0 })
        );
        assert_eq!(
            plan(
                &before,
                &[Edit::SetOwner(vec![2, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0])]
            ),
            Err(EditError::InvalidSid { edit: 0 })
        );
        assert!(matches!(
            plan(&before[..10], &[]),
            Err(EditError::Decode(_))
        ));
    }

    #[test]
    fn a_null_or_absent_dacl_takes_no_ace_edit() {
        // Owner SY only: no DACL.
        let mut absent = vec![1, 0, 0x00, 0x80];
        absent.extend_from_slice(&20u32.to_le_bytes());
        absent.extend_from_slice(&[0; 12]);
        absent.extend_from_slice(&SY);
        // DACL present bit with a zero offset: a null DACL.
        let mut null = absent.clone();
        null[2] = 0x04;
        for sd in [absent, null] {
            assert_eq!(
                plan(&sd, &[Edit::RemoveDaclAce { index: 0 }]),
                Err(EditError::NoDacl { edit: 0 })
            );
        }
    }

    #[test]
    fn a_plan_applies_only_to_the_bytes_it_was_made_from() {
        let before = descriptor();
        let plan = plan(&before, &[Edit::SetDaclProtected(false)]).expect("plan");
        assert_eq!(plan.apply(&before), Ok(plan.after()));
        let mut changed = before.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert_eq!(plan.apply(&changed), Err(EditError::Stale));
        assert_eq!(plan.apply(plan.after()), Err(EditError::Stale));
    }

    #[test]
    fn an_edit_that_would_overflow_an_ace_list_is_refused() {
        let sd = descriptor();
        let mut edits = Vec::new();
        for _ in 0..3500 {
            edits.push(Edit::InsertDaclAce {
                index: 0,
                ace_type: ACCESS_ALLOWED,
                flags: 0,
                mask: 1,
                sid: BA.to_vec(),
            });
        }
        assert_eq!(plan(&sd, &edits), Err(EditError::NotRepresentable));
    }

    fn simple(owner: &[u8], dacl: &[Vec<u8>]) -> Vec<u8> {
        let dacl = acl(dacl);
        let mut out = vec![1, 0];
        out.extend_from_slice(&(0x8000u16 | 0x0004).to_le_bytes());
        let dacl_at = 20u32;
        let owner_at = dacl_at + dacl.len() as u32;
        let group_at = owner_at + owner.len() as u32;
        for at in [owner_at, group_at, 0, dacl_at] {
            out.extend_from_slice(&at.to_le_bytes());
        }
        out.extend_from_slice(&dacl);
        out.extend_from_slice(owner);
        out.extend_from_slice(&BA);
        out
    }

    fn token(user: &[u8], groups: &[(&[u8], u32)]) -> access_check::Token {
        access_check::Token {
            user: user.to_vec(),
            groups: groups.iter().map(|(g, a)| (g.to_vec(), *a)).collect(),
            mandatory_policy: 0,
            privileges: access_check::Privileges::default(),
        }
    }

    #[test]
    fn each_edit_asks_for_the_right_windows_requires() {
        assert_eq!(
            required_access(&[Edit::SetOwner(SY.to_vec())]),
            access_check::WRITE_OWNER
        );
        assert_eq!(
            required_access(&[Edit::SetGroup(SY.to_vec())]),
            access_check::WRITE_OWNER
        );
        assert_eq!(
            required_access(&[Edit::SetDaclProtected(true)]),
            access_check::WRITE_DAC
        );
        assert_eq!(
            required_access(&[Edit::RemoveDaclAce { index: 0 }]),
            access_check::WRITE_DAC
        );
        assert_eq!(
            required_access(&[
                Edit::SetGroup(SY.to_vec()),
                Edit::RemoveDaclAce { index: 0 }
            ]),
            access_check::WRITE_OWNER | access_check::WRITE_DAC
        );
        assert_eq!(required_access(&[]), 0);
    }

    #[test]
    fn a_supplied_token_is_authorized_only_for_the_rights_it_holds() {
        const ENABLED: u32 = access_check::SE_GROUP_ENABLED;
        // Owner SY; WD may change the DACL but not the owner; AU is denied WRITE_DAC.
        let bytes = simple(
            &SY,
            &[
                ace(1, 0, access_check::WRITE_DAC, &AU),
                ace(0, 0, access_check::WRITE_DAC, &WD),
            ],
        );
        let sd = SecurityDescriptor::parse(&bytes).unwrap();
        let dacl_edit = [Edit::SetDaclProtected(true)];
        let owner_edit = [Edit::SetGroup(WD.to_vec())];
        let world = token(&BA, &[(&WD, ENABLED)]);
        assert_eq!(authorize(&sd, &dacl_edit, &world), Ok(()));
        assert_eq!(
            authorize(&sd, &owner_edit, &world),
            Err(AuthorizeError::Denied {
                required: access_check::WRITE_OWNER,
                granted: 0
            })
        );
        // The deny ACE comes first, so an authenticated user is refused.
        let authenticated = token(&BA, &[(&WD, ENABLED), (&AU, ENABLED)]);
        assert!(matches!(
            authorize(&sd, &dacl_edit, &authenticated),
            Err(AuthorizeError::Denied { .. })
        ));
        // The owner holds WRITE_DAC implicitly, whatever the DACL says of it.
        let owner = token(&SY, &[]);
        assert_eq!(authorize(&sd, &dacl_edit, &owner), Ok(()));
    }

    #[test]
    fn a_new_owner_must_be_one_the_token_may_assign() {
        const ENABLED: u32 = access_check::SE_GROUP_ENABLED;
        let bytes = simple(&SY, &[ace(0, 0, access_check::WRITE_OWNER, &WD)]);
        let sd = SecurityDescriptor::parse(&bytes).unwrap();
        let t = token(&AU, &[(&WD, ENABLED), (&BA, ENABLED | SE_GROUP_OWNER)]);
        assert_eq!(authorize(&sd, &[Edit::SetOwner(AU.to_vec())], &t), Ok(()));
        assert_eq!(authorize(&sd, &[Edit::SetOwner(BA.to_vec())], &t), Ok(()));
        assert_eq!(
            authorize(
                &sd,
                &[Edit::SetGroup(SY.to_vec()), Edit::SetOwner(WD.to_vec())],
                &t
            ),
            Err(AuthorizeError::OwnerNotAssignable { edit: 1 })
        );
        let deny_only = token(
            &AU,
            &[
                (&WD, ENABLED),
                (
                    &BA,
                    SE_GROUP_OWNER | access_check::SE_GROUP_USE_FOR_DENY_ONLY,
                ),
            ],
        );
        assert_eq!(
            authorize(&sd, &[Edit::SetOwner(BA.to_vec())], &deny_only),
            Err(AuthorizeError::OwnerNotAssignable { edit: 0 })
        );
    }

    #[test]
    fn a_descriptor_that_takes_no_decision_authorizes_nothing() {
        // The fixture's DACL holds an unknown ACE kind, which AccessCheck refuses.
        let bytes = descriptor();
        let sd = SecurityDescriptor::parse(&bytes).unwrap();
        let t = token(&SY, &[]);
        assert!(matches!(
            authorize(&sd, &[Edit::SetDaclProtected(false)], &t),
            Err(AuthorizeError::Access(_))
        ));
    }
}
