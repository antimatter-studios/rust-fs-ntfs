//! Discretionary access decisions for an explicit token, as Windows'
//! `AccessCheck` makes them ([MS-DTYP] 2.5.3.2):
//! <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/4b1c8d94-4ac4-4a8a-9d5c-ba7ab7b20dc0>.
//!
//! Only what the token states is used: its user, its groups with their
//! attributes, its integrity level SID (`S-1-16-*`), and its enabled
//! privileges. The host's own identity (root on Linux, Administrator on
//! Windows) conveys nothing. Mandatory labels are evaluated as [MS-DTYP]
//! `MandatoryIntegrityCheck` describes: an object without a label (or with an
//! inherit-only one) is medium with `NO_WRITE_UP`, and a token without an
//! integrity SID is medium too. A lower-integrity token is refused by the
//! object's label policy (`NO_*_UP`) and the token's `MandatoryPolicy`: with
//! `TOKEN_MANDATORY_POLICY_NO_WRITE_UP` the token itself refuses write-up,
//! while `TOKEN_MANDATORY_POLICY_OFF` and
//! `TOKEN_MANDATORY_POLICY_NEW_PROCESS_MIN` disable the mandatory check. A
//! descriptor holding a policy this module does not evaluate (a callback or
//! conditional ACE, an unknown ACE type in the DACL, or a resource attribute
//! or scoped policy in the SACL) is refused with [`AccessError::Unsupported`],
//! never guessed; an unknown token `MandatoryPolicy` or object label policy
//! bit is refused too.
//!
//! [`created_descriptor`] derives a new file's or directory's descriptor from
//! its parent's, applying [MS-DTYP] `ComputeInheritedACLfromParent` rules:
//! inheritable ACEs are copied with the propagation flags for the child kind,
//! effective inherited ACEs map generic rights and replace CREATOR OWNER and
//! CREATOR GROUP, and a creator descriptor's protected DACL or SACL keeps
//! the parent's ACEs out.

use crate::security_descriptor::{
    AceBody, Acl, AclState, DescriptorParts, OwnedAce, OwnedAcl, SecurityDescriptor,
};

/// `DELETE`.
pub const DELETE: u32 = 0x0001_0000;
/// `READ_CONTROL`.
pub const READ_CONTROL: u32 = 0x0002_0000;
/// `WRITE_DAC`.
pub const WRITE_DAC: u32 = 0x0004_0000;
/// `WRITE_OWNER`.
pub const WRITE_OWNER: u32 = 0x0008_0000;
/// `SYNCHRONIZE`.
pub const SYNCHRONIZE: u32 = 0x0010_0000;
/// `ACCESS_SYSTEM_SECURITY`.
pub const ACCESS_SYSTEM_SECURITY: u32 = 0x0100_0000;
/// `MAXIMUM_ALLOWED`.
pub const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
/// `GENERIC_ALL`.
pub const GENERIC_ALL: u32 = 0x1000_0000;
/// `GENERIC_EXECUTE`.
pub const GENERIC_EXECUTE: u32 = 0x2000_0000;
/// `GENERIC_WRITE`.
pub const GENERIC_WRITE: u32 = 0x4000_0000;
/// `GENERIC_READ`.
pub const GENERIC_READ: u32 = 0x8000_0000;

/// `SE_GROUP_ENABLED`: the group counts for allow and deny ACEs.
pub const SE_GROUP_ENABLED: u32 = 0x0000_0004;
/// `SE_GROUP_USE_FOR_DENY_ONLY`: the group counts for deny ACEs only.
pub const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x0000_0010;

/// `S-1-3-4`, OWNER RIGHTS.
const OWNER_RIGHTS: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 3, 4, 0, 0, 0];

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0x00;
const ACCESS_DENIED_ACE_TYPE: u8 = 0x01;
const ACCESS_ALLOWED_OBJECT_ACE_TYPE: u8 = 0x05;
const ACCESS_DENIED_OBJECT_ACE_TYPE: u8 = 0x06;
const SYSTEM_MANDATORY_LABEL_ACE_TYPE: u8 = 0x11;
const SYSTEM_MANDATORY_LABEL_NO_WRITE_UP: u32 = 0x1;
const SYSTEM_MANDATORY_LABEL_NO_READ_UP: u32 = 0x2;
const SYSTEM_MANDATORY_LABEL_NO_EXECUTE_UP: u32 = 0x4;
/// `TOKEN_MANDATORY_POLICY_OFF`: no mandatory integrity policy is enforced
/// for the token.
pub const TOKEN_MANDATORY_POLICY_OFF: u32 = 0x0;
/// `TOKEN_MANDATORY_POLICY_NO_WRITE_UP`: the token refuses write-up while it
/// is below the object's integrity level.
pub const TOKEN_MANDATORY_POLICY_NO_WRITE_UP: u32 = 0x1;
/// `TOKEN_MANDATORY_POLICY_NEW_PROCESS_MIN`: the token's child-process
/// integrity policy; no mandatory integrity check is enforced for the token.
pub const TOKEN_MANDATORY_POLICY_NEW_PROCESS_MIN: u32 = 0x2;
const MEDIUM_INTEGRITY_RID: u32 = 0x2000;
const SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE: u8 = 0x12;
const SYSTEM_SCOPED_POLICY_ID_ACE_TYPE: u8 = 0x13;
const OBJECT_INHERIT_ACE: u8 = 0x01;
const CONTAINER_INHERIT_ACE: u8 = 0x02;
const NO_PROPAGATE_INHERIT_ACE: u8 = 0x04;
const INHERIT_ONLY_ACE: u8 = 0x08;
const INHERITED_ACE: u8 = 0x10;
const DACL_PROTECTED: u16 = 0x1000;
const SACL_PROTECTED: u16 = 0x2000;

/// `S-1-3-0`, CREATOR OWNER.
const CREATOR_OWNER: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0];
/// `S-1-3-1`, CREATOR GROUP.
const CREATOR_GROUP: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 3, 1, 0, 0, 0];

/// How the four generic rights map to specific ones for an object type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GenericMapping {
    pub read: u32,
    pub write: u32,
    pub execute: u32,
    pub all: u32,
}

impl GenericMapping {
    /// Windows' mapping for files and directories (`FILE_GENERIC_*`,
    /// `FILE_ALL_ACCESS`).
    pub const FILE: Self = Self {
        read: 0x0012_0089,
        write: 0x0012_0116,
        execute: 0x0012_00a0,
        all: 0x001f_01ff,
    };

    /// `MapGenericMask`: each generic bit is replaced by its specific rights.
    pub fn map(&self, mask: u32) -> u32 {
        let mut out = mask & !(GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL);
        if mask & GENERIC_READ != 0 {
            out |= self.read;
        }
        if mask & GENERIC_WRITE != 0 {
            out |= self.write;
        }
        if mask & GENERIC_EXECUTE != 0 {
            out |= self.execute;
        }
        if mask & GENERIC_ALL != 0 {
            out |= self.all;
        }
        out
    }
}

/// The privileges `AccessCheck` itself consults. Only enabled ones are set.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Privileges {
    /// `SeSecurityPrivilege`: grants `ACCESS_SYSTEM_SECURITY`.
    pub security: bool,
    /// `SeTakeOwnershipPrivilege`: grants `WRITE_OWNER`.
    pub take_ownership: bool,
}

/// An explicit access token: the identity a decision is made for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    /// The user SID, in its binary form.
    pub user: Vec<u8>,
    /// Each group SID with its `SE_GROUP_*` attributes.
    pub groups: Vec<(Vec<u8>, u32)>,
    /// `Token.MandatoryPolicy`: `TOKEN_MANDATORY_POLICY_OFF`,
    /// `TOKEN_MANDATORY_POLICY_NO_WRITE_UP` or
    /// `TOKEN_MANDATORY_POLICY_NEW_PROCESS_MIN`. With `NO_WRITE_UP` a token
    /// below the object's integrity level refuses write-up; `OFF` and
    /// `NEW_PROCESS_MIN` disable the mandatory check.
    pub mandatory_policy: u32,
    pub privileges: Privileges,
}

/// Why no decision was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessError {
    /// The descriptor has no owner or no group; Windows refuses it too.
    MissingOwnerOrGroup,
    /// A policy this module does not evaluate. `ace_index` is the ACE's
    /// position in its ACL; `sacl` says which ACL.
    Unsupported {
        sacl: bool,
        ace_index: u16,
        ace_type: u8,
    },
    /// An ACE whose layout does not decode.
    MalformedAce { sacl: bool, ace_index: u16 },
    /// A token `MandatoryPolicy` that is not one of `OFF`, `NO_WRITE_UP` or
    /// `NEW_PROCESS_MIN`.
    UnsupportedTokenPolicy { policy: u32 },
    /// An object label policy with a bit outside `NO_WRITE_UP`,
    /// `NO_READ_UP` and `NO_EXECUTE_UP`.
    UnsupportedLabelPolicy { ace_index: u16, policy: u32 },
}

impl std::fmt::Display for AccessError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingOwnerOrGroup => write!(f, "the descriptor has no owner or no group"),
            Self::Unsupported {
                sacl,
                ace_index,
                ace_type,
            } => write!(
                f,
                "{} ACE {ace_index} has type {ace_type:#04x}, a policy that is not evaluated",
                if *sacl { "SACL" } else { "DACL" }
            ),
            Self::MalformedAce { sacl, ace_index } => write!(
                f,
                "{} ACE {ace_index} does not decode",
                if *sacl { "SACL" } else { "DACL" }
            ),
            Self::UnsupportedTokenPolicy { policy } => write!(
                f,
                "token mandatory policy {policy:#x} is not evaluated"
            ),
            Self::UnsupportedLabelPolicy { ace_index, policy } => write!(
                f,
                "SACL ACE {ace_index} has mandatory label policy {policy:#x}, a policy that is not evaluated"
            ),
        }
    }
}

impl std::error::Error for AccessError {}

/// A decision: `granted` is what `AccessCheck` returns as GrantedAccess, and
/// `allowed` is its AccessStatus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    pub granted: u32,
    pub allowed: bool,
}

/// Decides `desired` for `token` against `sd`, mapping generic rights with
/// `mapping`. A denial grants nothing.
pub fn access_check(
    sd: &SecurityDescriptor<'_>,
    token: &Token,
    desired: u32,
    mapping: &GenericMapping,
) -> Result<Decision, AccessError> {
    let (Some(owner), Some(_)) = (sd.owner, sd.group) else {
        return Err(AccessError::MissingOwnerOrGroup);
    };
    let label = mandatory_label(sd)?;
    let mandatory_denied = mandatory_denied(token, &label)?;
    let aces: Vec<(bool, u32, &[u8])> = applicable_aces(sd)?
        .into_iter()
        .map(|a| (a.deny, a.mask, a.sid))
        .collect();

    let is_owner = holds(token, owner.as_bytes(), false);
    let owner_rights_present = aces.iter().any(|(_, _, sid)| *sid == OWNER_RIGHTS);
    // An ACE applies when the token holds its SID: the user, an enabled group,
    // or for a deny ACE a deny-only group. OWNER RIGHTS applies to the owner.
    let applies = |deny: bool, sid: &[u8]| {
        if sid == OWNER_RIGHTS {
            is_owner
        } else {
            holds(token, sid, deny)
        }
    };

    let maximum = desired & MAXIMUM_ALLOWED != 0;
    let wanted = mapping.map(desired & !MAXIMUM_ALLOWED);
    let mut granted = 0u32;
    if wanted & ACCESS_SYSTEM_SECURITY != 0 {
        if !token.privileges.security {
            return Ok(DENIED);
        }
        granted |= ACCESS_SYSTEM_SECURITY;
    }
    if token.privileges.take_ownership && wanted & WRITE_OWNER != 0 {
        granted |= WRITE_OWNER;
    }
    if is_owner && !owner_rights_present {
        granted |= READ_CONTROL | WRITE_DAC;
    }

    let null_dacl = !matches!(sd.dacl_state(), AclState::Empty(_) | AclState::NonEmpty(_));
    if null_dacl {
        // ACCESS_SYSTEM_SECURITY in `wanted` was granted above or refused.
        let all = if maximum {
            mapping.all | wanted
        } else {
            wanted
        };
        return Ok(Decision {
            granted: (granted | all) & !mandatory_denied,
            allowed: true,
        }
        .finish(wanted, maximum));
    }

    if maximum {
        let mut denied = 0u32;
        for &(deny, mask, sid) in &aces {
            if !applies(deny, sid) {
                continue;
            }
            if deny {
                denied |= mask & !granted;
            } else {
                granted |= mask & !denied;
            }
        }
    } else {
        for &(deny, mask, sid) in &aces {
            let remaining = wanted & !granted;
            if remaining == 0 {
                break;
            }
            if !applies(deny, sid) {
                continue;
            }
            if deny {
                if mask & remaining != 0 {
                    return Ok(DENIED);
                }
            } else {
                granted |= mask & remaining;
            }
        }
    }
    Ok(Decision {
        granted: granted & !mandatory_denied,
        allowed: true,
    }
    .finish(wanted, maximum))
}

/// The kind of object being created: a file inherits object-inherit ACEs and a
/// directory inherits container-inherit ACEs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewObject {
    File,
    Directory,
}

/// Builds the descriptor of a new object created in `parent`, with its owner
/// and group taken from `creator` when that supplies them and otherwise from
/// `owner` and `group`. Inheritable ACEs from `parent` are copied as
/// [MS-DTYP] `ComputeInheritedACLfromParent` describes, effective inherited
/// ACEs are mapped with `mapping` and substitute CREATOR OWNER and CREATOR
/// GROUP, and a `creator` descriptor's protected DACL or SACL keeps the
/// parent's ACEs out of that ACL. Unsupported SACL policies are refused.
pub fn created_descriptor(
    parent: &SecurityDescriptor<'_>,
    creator: Option<&SecurityDescriptor<'_>>,
    object: NewObject,
    owner: &[u8],
    group: &[u8],
    mapping: &GenericMapping,
) -> Result<Vec<u8>, AccessError> {
    let mut parts = DescriptorParts::from_descriptor(parent);
    parts.owner = Some(
        creator
            .and_then(|c| c.owner)
            .map_or(owner, |s| s.as_bytes())
            .to_vec(),
    );
    parts.group = Some(
        creator
            .and_then(|c| c.group)
            .map_or(group, |s| s.as_bytes())
            .to_vec(),
    );
    let dacl_protected = creator.is_some_and(|c| c.header.control & DACL_PROTECTED != 0);
    let sacl_protected = creator.is_some_and(|c| c.header.control & SACL_PROTECTED != 0);
    parts.dacl = created_acl(
        parent.dacl_state().acl(),
        creator.and_then(|c| c.dacl()),
        dacl_protected,
        object,
        owner,
        group,
        mapping,
        false,
    )?;
    parts.sacl = created_acl(
        parent.sacl_state().acl(),
        creator.and_then(|c| c.sacl()),
        sacl_protected,
        object,
        owner,
        group,
        mapping,
        true,
    )?;
    let mut control = creator.map_or(parent.header.control, |c| c.header.control);
    control &= !(DACL_PROTECTED | SACL_PROTECTED);
    if dacl_protected {
        control |= DACL_PROTECTED;
    }
    if sacl_protected {
        control |= SACL_PROTECTED;
    }
    if creator.is_some() {
        // The creator's present bits describe its absent or null ACLs; a
        // non-null result keeps the bit set via the source control.
    }
    if parts.dacl.is_some() {
        control |= 0x0004;
    }
    if parts.sacl.is_some() {
        control |= 0x0010;
    }
    parts.control = control;
    parts.layout.clear();
    parts.tail.clear();
    Ok(parts.encode())
}

#[allow(clippy::too_many_arguments)]
fn created_acl(
    parent: Option<Acl<'_>>,
    creator: Option<Acl<'_>>,
    protected: bool,
    object: NewObject,
    owner: &[u8],
    group: &[u8],
    mapping: &GenericMapping,
    sacl: bool,
) -> Result<Option<OwnedAcl>, AccessError> {
    let inherited = match parent {
        Some(acl) => inherited_aces(acl, object, owner, group, mapping, sacl)?,
        None => Vec::new(),
    };
    let mut aces = Vec::new();
    let (mut revision, mut sbz1, mut sbz2, mut padding) = (2, 0, 0, Vec::new());
    if let Some(acl) = creator {
        if sacl {
            check_supported_sacl(acl)?;
        }
        let mut owned = OwnedAcl::from_acl(acl);
        revision = owned.revision;
        sbz1 = owned.sbz1;
        sbz2 = owned.sbz2;
        padding = owned.padding;
        for mut ace in owned.aces.drain(..) {
            if protected {
                ace.flags &= !INHERITED_ACE;
            }
            aces.push(ace);
        }
    }
    if !protected {
        aces.extend(inherited);
    }
    if creator.is_none() && parent.is_none() {
        return Ok(None);
    }
    Ok(Some(OwnedAcl {
        revision,
        sbz1,
        sbz2,
        aces,
        padding,
    }))
}

fn check_supported_sacl(acl: Acl<'_>) -> Result<(), AccessError> {
    for (i, ace) in acl.aces().enumerate() {
        if matches!(
            ace.ace_type,
            SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE | SYSTEM_SCOPED_POLICY_ID_ACE_TYPE
        ) {
            return Err(AccessError::Unsupported {
                sacl: true,
                ace_index: i as u16,
                ace_type: ace.ace_type,
            });
        }
    }
    Ok(())
}

fn inherited_aces(
    acl: Acl<'_>,
    object: NewObject,
    owner: &[u8],
    group: &[u8],
    mapping: &GenericMapping,
    sacl: bool,
) -> Result<Vec<OwnedAce>, AccessError> {
    if sacl {
        check_supported_sacl(acl)?;
    }
    let mut out = Vec::new();
    for ace in acl.aces() {
        let flags =
            ace.flags & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE | NO_PROPAGATE_INHERIT_ACE);
        let (inherited, effective, new_flags) = match object {
            NewObject::File => {
                if flags & OBJECT_INHERIT_ACE != 0 {
                    (true, true, INHERITED_ACE)
                } else {
                    (false, false, 0)
                }
            }
            NewObject::Directory => {
                if flags & CONTAINER_INHERIT_ACE != 0 {
                    let mut f = INHERITED_ACE;
                    if flags & NO_PROPAGATE_INHERIT_ACE == 0 {
                        f |= CONTAINER_INHERIT_ACE;
                        if flags & OBJECT_INHERIT_ACE != 0 {
                            f |= OBJECT_INHERIT_ACE;
                        }
                    }
                    (true, true, f)
                } else if flags & OBJECT_INHERIT_ACE != 0 && flags & NO_PROPAGATE_INHERIT_ACE == 0 {
                    (
                        true,
                        false,
                        INHERITED_ACE | INHERIT_ONLY_ACE | OBJECT_INHERIT_ACE,
                    )
                } else {
                    (false, false, 0)
                }
            }
        };
        if !inherited {
            continue;
        }
        let mut owned = OwnedAce::from_ace(ace);
        owned.flags = new_flags;
        if effective {
            if let AceBody::Fields { mask, sid, .. } = &mut owned.body {
                *mask = mapping.map(*mask);
                if sid.as_slice() == CREATOR_OWNER {
                    *sid = owner.to_vec();
                } else if sid.as_slice() == CREATOR_GROUP {
                    *sid = group.to_vec();
                }
            }
        }
        out.push(owned);
    }
    Ok(out)
}

/// What decides one right in [`explain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// `SeSecurityPrivilege` grants `ACCESS_SYSTEM_SECURITY`.
    SecurityPrivilege,
    /// `SeTakeOwnershipPrivilege` grants `WRITE_OWNER`.
    TakeOwnershipPrivilege,
    /// The owner's implicit `READ_CONTROL` and `WRITE_DAC`, given when the
    /// DACL holds no OWNER RIGHTS ACE.
    Owner,
    /// A null or absent DACL grants every right.
    NullDacl,
    /// The access-allowed ACE at this position in the DACL grants the right.
    Allow { ace_index: u16 },
    /// The access-denied ACE at this position in the DACL denies the right.
    Deny { ace_index: u16 },
    /// The mandatory integrity check refuses the right to a token of lower
    /// integrity: its label ACE at this position in the SACL (or the implicit
    /// medium default when `u16::MAX`), or the token's `MandatoryPolicy`.
    MandatoryLabel { ace_index: u16 },
    /// Nothing grants the right, so it is not granted.
    Unmatched,
}

impl Source {
    /// Whether this source grants the right.
    pub fn grants(self) -> bool {
        !matches!(
            self,
            Self::Deny { .. } | Self::MandatoryLabel { .. } | Self::Unmatched
        )
    }
}

/// The effective policy for one right: what decides it for the token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RightExplanation {
    /// A single access right (one bit), after generic mapping.
    pub right: u32,
    pub source: Source,
}

/// Explains the effective policy behind `access_check`: for each right in
/// `desired` (mapped with `mapping`; `MAXIMUM_ALLOWED` explains every right
/// in `mapping.all`), lowest bit first, the privilege, owner rule, null DACL
/// or DACL ACE that grants or denies it for `token`. A right is granted
/// exactly when `access_check` with `MAXIMUM_ALLOWED` grants it, and a request
/// is allowed exactly when every right it names is granted. Refuses what
/// `access_check` refuses.
pub fn explain(
    sd: &SecurityDescriptor<'_>,
    token: &Token,
    desired: u32,
    mapping: &GenericMapping,
) -> Result<Vec<RightExplanation>, AccessError> {
    let (Some(owner), Some(_)) = (sd.owner, sd.group) else {
        return Err(AccessError::MissingOwnerOrGroup);
    };
    let label = mandatory_label(sd)?;
    let mandatory_denied = mandatory_denied(token, &label)?;
    let aces = applicable_aces(sd)?;
    let is_owner = holds(token, owner.as_bytes(), false);
    let owner_rights_present = aces.iter().any(|a| a.sid == OWNER_RIGHTS);
    let null_dacl = !matches!(sd.dacl_state(), AclState::Empty(_) | AclState::NonEmpty(_));
    let explicit = mapping.map(desired & !MAXIMUM_ALLOWED);
    let mut wanted = explicit;
    if desired & MAXIMUM_ALLOWED != 0 {
        wanted |= mapping.all;
    }
    let mut out = Vec::new();
    for bit in (0..32).map(|b| 1u32 << b).filter(|b| wanted & b != 0) {
        let source = if bit & mandatory_denied != 0 {
            Source::MandatoryLabel {
                ace_index: label.ace_index,
            }
        } else if bit == ACCESS_SYSTEM_SECURITY {
            // Only the privilege grants it, and only when it was asked for:
            // AccessCheck does not include a privilege right in MAXIMUM_ALLOWED.
            if token.privileges.security && explicit & bit != 0 {
                Source::SecurityPrivilege
            } else {
                Source::Unmatched
            }
        } else if bit == WRITE_OWNER && token.privileges.take_ownership && explicit & bit != 0 {
            Source::TakeOwnershipPrivilege
        } else if bit & (READ_CONTROL | WRITE_DAC) != 0 && is_owner && !owner_rights_present {
            Source::Owner
        } else if null_dacl {
            Source::NullDacl
        } else {
            // The first ACE that applies to the token and names the right
            // decides it; a later ACE never changes that.
            aces.iter()
                .find(|a| {
                    a.mask & bit != 0
                        && if a.sid == OWNER_RIGHTS {
                            is_owner
                        } else {
                            holds(token, a.sid, a.deny)
                        }
                })
                .map_or(Source::Unmatched, |a| {
                    if a.deny {
                        Source::Deny { ace_index: a.index }
                    } else {
                        Source::Allow { ace_index: a.index }
                    }
                })
        };
        out.push(RightExplanation { right: bit, source });
    }
    Ok(out)
}

/// The object's mandatory label: its integrity level, policy mask and the
/// SACL index of the ACE that named it (`u16::MAX` for the implicit medium
/// default when no non-inherit-only label exists).
#[derive(Debug, Clone, Copy)]
struct MandatoryLabel {
    ace_index: u16,
    integrity_rid: u32,
    policy: u32,
}

/// The first `SYSTEM_MANDATORY_LABEL_ACE` in the SACL, decoded. Decoding
/// happens before any right is granted, so a malformed label is refused rather
/// than replaced by the default.
fn mandatory_label(sd: &SecurityDescriptor<'_>) -> Result<MandatoryLabel, AccessError> {
    let default = MandatoryLabel {
        ace_index: u16::MAX,
        integrity_rid: MEDIUM_INTEGRITY_RID,
        policy: SYSTEM_MANDATORY_LABEL_NO_WRITE_UP,
    };
    let Some(sacl) = sd.sacl_state().acl() else {
        return Ok(default);
    };
    for (i, ace) in sacl.aces().enumerate() {
        if ace.ace_type != SYSTEM_MANDATORY_LABEL_ACE_TYPE {
            continue;
        }
        let index = i as u16;
        let bytes = ace.as_bytes();
        let malformed = Err(AccessError::MalformedAce {
            sacl: true,
            ace_index: index,
        });
        if bytes.len() < 16 {
            return malformed;
        }
        let count = usize::from(bytes[9]);
        let sid_len = count.checked_mul(4).and_then(|n| n.checked_add(8));
        let Some(sid_len) = sid_len else {
            return malformed;
        };
        if bytes.len() < 8 + sid_len {
            return malformed;
        }
        let sid = &bytes[8..8 + sid_len];
        let Some(rid) = integrity_rid(sid) else {
            return malformed;
        };
        if ace.flags & INHERIT_ONLY_ACE != 0 {
            return Ok(default);
        }
        let policy = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if policy
            & !(SYSTEM_MANDATORY_LABEL_NO_WRITE_UP
                | SYSTEM_MANDATORY_LABEL_NO_READ_UP
                | SYSTEM_MANDATORY_LABEL_NO_EXECUTE_UP)
            != 0
        {
            return Err(AccessError::UnsupportedLabelPolicy {
                ace_index: index,
                policy,
            });
        }
        return Ok(MandatoryLabel {
            ace_index: index,
            integrity_rid: rid,
            policy,
        });
    }
    Ok(default)
}

/// The RID of an integrity-level SID (`S-1-16-<rid>`).
fn integrity_rid(sid: &[u8]) -> Option<u32> {
    if sid.len() != 12 || sid[0] != 1 || sid[1] != 1 {
        return None;
    }
    if sid[2..8] != [0, 0, 0, 0, 0, 16] {
        return None;
    }
    Some(u32::from_le_bytes([sid[8], sid[9], sid[10], sid[11]]))
}

/// The token's integrity level: the highest `S-1-16-*` SID among its groups,
/// or medium when the token names none.
fn token_integrity_rid(token: &Token) -> u32 {
    token
        .groups
        .iter()
        .filter_map(|(sid, _)| integrity_rid(sid))
        .max()
        .unwrap_or(MEDIUM_INTEGRITY_RID)
}

/// The rights a lower-integrity token is refused by its own `MandatoryPolicy`
/// (`NO_WRITE_UP`) and `label` (`NO_*_UP`).
fn mandatory_denied(token: &Token, label: &MandatoryLabel) -> Result<u32, AccessError> {
    if !matches!(
        token.mandatory_policy,
        TOKEN_MANDATORY_POLICY_OFF
            | TOKEN_MANDATORY_POLICY_NO_WRITE_UP
            | TOKEN_MANDATORY_POLICY_NEW_PROCESS_MIN
    ) {
        return Err(AccessError::UnsupportedTokenPolicy {
            policy: token.mandatory_policy,
        });
    }
    if token.mandatory_policy == TOKEN_MANDATORY_POLICY_OFF
        || token.mandatory_policy == TOKEN_MANDATORY_POLICY_NEW_PROCESS_MIN
    {
        return Ok(0);
    }
    if token_integrity_rid(token) >= label.integrity_rid {
        return Ok(0);
    }
    let mut denied = 0;
    if token.mandatory_policy == TOKEN_MANDATORY_POLICY_NO_WRITE_UP
        || label.policy & SYSTEM_MANDATORY_LABEL_NO_WRITE_UP != 0
    {
        denied |= FILE_WRITE_DATA
            | FILE_APPEND_DATA
            | FILE_DELETE_CHILD
            | FILE_WRITE_EA
            | FILE_WRITE_ATTRIBUTES
            | DELETE
            | WRITE_DAC
            | WRITE_OWNER;
    }
    if label.policy & SYSTEM_MANDATORY_LABEL_NO_READ_UP != 0 {
        denied |= FILE_READ_DATA | FILE_READ_EA | FILE_READ_ATTRIBUTES | READ_CONTROL;
    }
    if label.policy & SYSTEM_MANDATORY_LABEL_NO_EXECUTE_UP != 0 {
        denied |= FILE_EXECUTE;
    }
    Ok(denied)
}

/// A DACL ACE that takes part in a decision, with its position in the DACL.
struct Applicable<'a> {
    index: u16,
    deny: bool,
    mask: u32,
    sid: &'a [u8],
}

/// The DACL ACEs a plain `AccessCheck` reads, in order. Every one is decoded
/// before any right is granted, so a refusal never depends on where a walk
/// would have stopped.
fn applicable_aces<'a>(sd: &SecurityDescriptor<'a>) -> Result<Vec<Applicable<'a>>, AccessError> {
    // The SACL's access policies (integrity label, resource attributes,
    // central access policy) are not evaluated, so a descriptor that holds
    // one is refused rather than decided without it.
    if let Some(sacl) = sd.sacl_state().acl() {
        for (i, ace) in sacl.aces().enumerate() {
            if matches!(
                ace.ace_type,
                SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE | SYSTEM_SCOPED_POLICY_ID_ACE_TYPE
            ) {
                return Err(AccessError::Unsupported {
                    sacl: true,
                    ace_index: i as u16,
                    ace_type: ace.ace_type,
                });
            }
        }
    }
    let mut aces = Vec::new();
    if let Some(dacl) = sd.dacl_state().acl() {
        for (i, ace) in dacl.aces().enumerate() {
            let index = i as u16;
            if ace.flags & INHERIT_ONLY_ACE != 0 {
                continue;
            }
            let deny = match ace.ace_type {
                ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_OBJECT_ACE_TYPE => false,
                ACCESS_DENIED_ACE_TYPE | ACCESS_DENIED_OBJECT_ACE_TYPE => true,
                other => {
                    return Err(AccessError::Unsupported {
                        sacl: false,
                        ace_index: index,
                        ace_type: other,
                    })
                }
            };
            let fields = ace
                .fields()
                .ok()
                .flatten()
                .ok_or(AccessError::MalformedAce {
                    sacl: false,
                    ace_index: index,
                })?;
            // With no object type list (plain AccessCheck), an object ACE that
            // names an object type applies to nothing.
            if fields.object_type.is_some() {
                continue;
            }
            aces.push(Applicable {
                index,
                deny,
                mask: fields.mask,
                sid: fields.sid.as_bytes(),
            });
        }
    }
    Ok(aces)
}

const DENIED: Decision = Decision {
    granted: 0,
    allowed: false,
};

impl Decision {
    /// Every right asked for must be granted; MAXIMUM_ALLOWED alone must grant
    /// something. A non-maximum request returns exactly what was asked.
    fn finish(self, wanted: u32, maximum: bool) -> Self {
        if wanted & !self.granted != 0 || (maximum && self.granted == 0) {
            return DENIED;
        }
        if maximum {
            self
        } else {
            Decision {
                granted: wanted,
                allowed: true,
            }
        }
    }
}

/// An operation on a mounted file or directory whose native rights are
/// checked through [`access_check_operation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    /// Traverse a directory (`FILE_TRAVERSE`).
    Traverse,
    /// Read data, attributes or extended attributes (`FILE_READ_*`).
    Read,
    /// Write or append data, attributes or extended attributes
    /// (`FILE_WRITE_*`).
    Write,
    /// Create a file in a directory (`FILE_ADD_FILE`).
    CreateFile,
    /// Create a directory in a directory (`FILE_ADD_SUBDIRECTORY`).
    CreateDirectory,
    /// Delete a file or directory (`DELETE`).
    Delete,
    /// Rename a file or directory: `DELETE` on this object, and
    /// [`Operation::CreateFile`] or [`Operation::CreateDirectory`] on the
    /// directory it moves into.
    Rename,
    /// Edit the DACL (`WRITE_DAC`).
    EditAcl,
    /// Edit the owner or group (`WRITE_OWNER`).
    EditOwner,
}

/// `FILE_READ_DATA`; also `FILE_LIST_DIRECTORY` on a directory.
pub const FILE_READ_DATA: u32 = 0x0000_0001;
/// `FILE_WRITE_DATA`; also `FILE_ADD_FILE` on a directory.
pub const FILE_WRITE_DATA: u32 = 0x0000_0002;
/// `FILE_APPEND_DATA`; also `FILE_ADD_SUBDIRECTORY` on a directory.
pub const FILE_APPEND_DATA: u32 = 0x0000_0004;
/// `FILE_DELETE_CHILD`.
pub const FILE_DELETE_CHILD: u32 = 0x0000_0040;
/// `FILE_READ_EA`.
pub const FILE_READ_EA: u32 = 0x0000_0008;
/// `FILE_WRITE_EA`.
pub const FILE_WRITE_EA: u32 = 0x0000_0010;
/// `FILE_EXECUTE`; also `FILE_TRAVERSE` on a directory.
pub const FILE_EXECUTE: u32 = 0x0000_0020;
/// `FILE_READ_ATTRIBUTES`.
pub const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
/// `FILE_WRITE_ATTRIBUTES`.
pub const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;

/// The rights Windows checks for `operation` on one object.
pub fn required_access(operation: Operation) -> u32 {
    match operation {
        Operation::Traverse => FILE_EXECUTE,
        Operation::Read => FILE_READ_DATA | FILE_READ_EA | FILE_READ_ATTRIBUTES,
        Operation::Write => {
            FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES
        }
        Operation::CreateFile => FILE_WRITE_DATA,
        Operation::CreateDirectory => FILE_APPEND_DATA,
        Operation::Delete | Operation::Rename => DELETE,
        Operation::EditAcl => WRITE_DAC,
        Operation::EditOwner => WRITE_OWNER,
    }
}

/// Decides `operation` for `token` against `sd` through [`access_check`].
pub fn access_check_operation(
    sd: &SecurityDescriptor<'_>,
    token: &Token,
    operation: Operation,
) -> Result<Decision, AccessError> {
    access_check(sd, token, required_access(operation), &GenericMapping::FILE)
}

/// Whether `token` holds `sid`: as its user, as an enabled group, or (when
/// `deny` is set) as a deny-only group.
fn holds(token: &Token, sid: &[u8], deny: bool) -> bool {
    token.user == sid
        || token.groups.iter().any(|(group, attributes)| {
            group == sid
                && (attributes & SE_GROUP_ENABLED != 0
                    || (deny && attributes & SE_GROUP_USE_FOR_DENY_ONLY != 0))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(sub: &[u32], authority: u8) -> Vec<u8> {
        let mut b = vec![1, sub.len() as u8, 0, 0, 0, 0, 0, authority];
        for s in sub {
            b.extend_from_slice(&s.to_le_bytes());
        }
        b
    }
    fn user() -> Vec<u8> {
        sid(&[21, 1, 2, 3, 1001], 5)
    }
    fn other() -> Vec<u8> {
        sid(&[21, 1, 2, 3, 1002], 5)
    }
    fn world() -> Vec<u8> {
        sid(&[0], 1)
    }
    fn admins() -> Vec<u8> {
        sid(&[32, 544], 5)
    }

    fn ace(ace_type: u8, flags: u8, mask: u32, sid: &[u8]) -> Vec<u8> {
        let size = 8 + sid.len();
        let mut a = vec![ace_type, flags];
        a.extend_from_slice(&(size as u16).to_le_bytes());
        a.extend_from_slice(&mask.to_le_bytes());
        a.extend_from_slice(sid);
        a
    }

    /// A self-relative descriptor: owner, group, then a DACL of `aces`
    /// (`None` for a null DACL) and an optional SACL.
    fn descriptor(owner: &[u8], dacl: Option<&[Vec<u8>]>, sacl: Option<&[Vec<u8>]>) -> Vec<u8> {
        let group = sid(&[18], 5);
        let mut b = vec![0u8; 20];
        let mut control: u16 = 0x8000 | 0x4;
        b[0] = 1;
        let owner_at = b.len() as u32;
        b.extend_from_slice(owner);
        let group_at = b.len() as u32;
        b.extend_from_slice(&group);
        let acl = |aces: &[Vec<u8>], b: &mut Vec<u8>| {
            let at = b.len() as u32;
            let size: usize = 8 + aces.iter().map(Vec::len).sum::<usize>();
            b.extend_from_slice(&[2, 0]);
            b.extend_from_slice(&(size as u16).to_le_bytes());
            b.extend_from_slice(&(aces.len() as u16).to_le_bytes());
            b.extend_from_slice(&[0, 0]);
            for a in aces {
                b.extend_from_slice(a);
            }
            at
        };
        let mut sacl_at = 0;
        if let Some(aces) = sacl {
            control |= 0x10;
            sacl_at = acl(aces, &mut b);
        }
        let dacl_at = match dacl {
            Some(aces) => acl(aces, &mut b),
            None => 0,
        };
        b[2..4].copy_from_slice(&control.to_le_bytes());
        b[4..8].copy_from_slice(&owner_at.to_le_bytes());
        b[8..12].copy_from_slice(&group_at.to_le_bytes());
        b[12..16].copy_from_slice(&sacl_at.to_le_bytes());
        b[16..20].copy_from_slice(&dacl_at.to_le_bytes());
        b
    }

    fn token() -> Token {
        Token {
            user: user(),
            groups: vec![
                (world(), SE_GROUP_ENABLED | 0x3),
                (admins(), SE_GROUP_USE_FOR_DENY_ONLY),
            ],
            mandatory_policy: 0,
            privileges: Privileges::default(),
        }
    }

    fn check(bytes: &[u8], token: &Token, desired: u32) -> Result<Decision, AccessError> {
        let sd = SecurityDescriptor::parse(bytes).expect("test descriptor parses");
        access_check(&sd, token, desired, &GenericMapping::FILE)
    }

    fn granted(g: u32) -> Result<Decision, AccessError> {
        Ok(Decision {
            granted: g,
            allowed: true,
        })
    }
    const DENIED: Result<Decision, AccessError> = Ok(Decision {
        granted: 0,
        allowed: false,
    });

    #[test]
    fn an_allow_grants_exactly_the_rights_asked_for() {
        let sd = descriptor(&other(), Some(&[ace(0, 0, 0x3, &world())]), None);
        assert_eq!(check(&sd, &token(), 0x1), granted(0x1));
        assert_eq!(check(&sd, &token(), 0x3), granted(0x3));
        assert_eq!(check(&sd, &token(), 0x5), DENIED);
        assert_eq!(check(&sd, &token(), MAXIMUM_ALLOWED), granted(0x3));
    }

    #[test]
    fn ace_order_decides_between_allow_and_deny() {
        let deny_first = descriptor(
            &other(),
            Some(&[ace(1, 0, 0x1, &world()), ace(0, 0, 0x3, &world())]),
            None,
        );
        assert_eq!(check(&deny_first, &token(), 0x1), DENIED);
        assert_eq!(check(&deny_first, &token(), 0x2), granted(0x2));
        assert_eq!(check(&deny_first, &token(), MAXIMUM_ALLOWED), granted(0x2));
        let allow_first = descriptor(
            &other(),
            Some(&[ace(0, 0, 0x1, &world()), ace(1, 0, 0x1, &world())]),
            None,
        );
        assert_eq!(check(&allow_first, &token(), 0x1), granted(0x1));
        assert_eq!(check(&allow_first, &token(), MAXIMUM_ALLOWED), granted(0x1));
    }

    #[test]
    fn a_null_dacl_grants_everything_and_an_empty_one_nothing() {
        let null = descriptor(&other(), None, None);
        assert_eq!(check(&null, &token(), 0x80000), granted(0x80000));
        assert_eq!(
            check(&null, &token(), MAXIMUM_ALLOWED),
            granted(GenericMapping::FILE.all)
        );
        let empty = descriptor(&other(), Some(&[]), None);
        assert_eq!(check(&empty, &token(), 0x1), DENIED);
        assert_eq!(check(&empty, &token(), MAXIMUM_ALLOWED), DENIED);
    }

    #[test]
    fn inherit_only_aces_and_other_sids_do_not_apply() {
        let sd = descriptor(
            &other(),
            Some(&[
                ace(0, INHERIT_ONLY_ACE, 0x1, &world()),
                ace(0, 0, 0x1, &other()),
            ]),
            None,
        );
        assert_eq!(check(&sd, &token(), 0x1), DENIED);
    }

    #[test]
    fn a_deny_only_group_matches_deny_aces_but_never_allows() {
        let allow = descriptor(&other(), Some(&[ace(0, 0, 0x1, &admins())]), None);
        assert_eq!(check(&allow, &token(), 0x1), DENIED);
        let deny = descriptor(
            &other(),
            Some(&[ace(1, 0, 0x1, &admins()), ace(0, 0, 0x1, &world())]),
            None,
        );
        assert_eq!(check(&deny, &token(), 0x1), DENIED);
    }

    #[test]
    fn the_owner_may_read_and_write_the_dacl_unless_owner_rights_say_otherwise() {
        let owned = descriptor(&user(), Some(&[]), None);
        assert_eq!(
            check(&owned, &token(), READ_CONTROL | WRITE_DAC),
            granted(READ_CONTROL | WRITE_DAC)
        );
        assert_eq!(check(&owned, &token(), WRITE_OWNER), DENIED);
        assert_eq!(
            check(&owned, &token(), MAXIMUM_ALLOWED),
            granted(READ_CONTROL | WRITE_DAC)
        );
        let limited = descriptor(&user(), Some(&[ace(0, 0, 0x1, &OWNER_RIGHTS)]), None);
        assert_eq!(check(&limited, &token(), READ_CONTROL), DENIED);
        assert_eq!(check(&limited, &token(), 0x1), granted(0x1));
        assert_eq!(check(&limited, &token(), MAXIMUM_ALLOWED), granted(0x1));
    }

    #[test]
    fn generic_rights_are_mapped_before_the_aces_are_read() {
        let read = descriptor(
            &other(),
            Some(&[ace(0, 0, GenericMapping::FILE.read, &world())]),
            None,
        );
        assert_eq!(
            check(&read, &token(), GENERIC_READ),
            granted(GenericMapping::FILE.read)
        );
        assert_eq!(check(&read, &token(), GENERIC_WRITE), DENIED);
    }

    #[test]
    fn privileges_grant_only_what_they_name_and_only_when_held() {
        let sd = descriptor(&other(), Some(&[]), None);
        assert_eq!(check(&sd, &token(), WRITE_OWNER), DENIED);
        assert_eq!(check(&sd, &token(), ACCESS_SYSTEM_SECURITY), DENIED);
        let mut held = token();
        held.privileges = Privileges {
            security: true,
            take_ownership: true,
        };
        assert_eq!(check(&sd, &held, WRITE_OWNER), granted(WRITE_OWNER));
        assert_eq!(
            check(&sd, &held, ACCESS_SYSTEM_SECURITY),
            granted(ACCESS_SYSTEM_SECURITY)
        );
        assert_eq!(check(&sd, &held, WRITE_OWNER | 0x1), DENIED);
        assert_eq!(check(&sd, &held, MAXIMUM_ALLOWED), DENIED);
    }

    #[test]
    fn a_policy_that_is_not_evaluated_is_refused() {
        let callback = descriptor(
            &other(),
            Some(&[ace(0, 0, 0x1, &world()), ace(9, 0, 0x1, &world())]),
            None,
        );
        assert_eq!(
            check(&callback, &token(), 0x1),
            Err(AccessError::Unsupported {
                sacl: false,
                ace_index: 1,
                ace_type: 9
            })
        );
        let resource = descriptor(
            &other(),
            Some(&[ace(0, 0, 0x1, &world())]),
            Some(&[ace(0x12, 0, 0x1, &sid(&[0x3000], 16))]),
        );
        assert_eq!(
            check(&resource, &token(), 0x1),
            Err(AccessError::Unsupported {
                sacl: true,
                ace_index: 0,
                ace_type: 0x12
            })
        );
        let mut no_owner = descriptor(&other(), Some(&[]), None);
        no_owner[4..8].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            check(&no_owner, &token(), 0x1),
            Err(AccessError::MissingOwnerOrGroup)
        );
    }

    const NO_WRITE_UP: u32 = 0x1;
    const NO_READ_UP: u32 = 0x2;
    const NO_EXECUTE_UP: u32 = 0x4;

    fn token_at(integrity_rid: u32) -> Token {
        let mut t = token();
        t.groups.push((sid(&[integrity_rid], 16), 0x20));
        t.mandatory_policy = TOKEN_MANDATORY_POLICY_NO_WRITE_UP;
        t
    }

    fn labelled(
        owner: &[u8],
        dacl: Option<&[Vec<u8>]>,
        label_flags: u8,
        policy: u32,
        integrity_rid: u32,
    ) -> Vec<u8> {
        let label = ace(0x11, label_flags, policy, &sid(&[integrity_rid], 16));
        descriptor(owner, dacl, Some(&[label]))
    }

    #[test]
    fn mandatory_integrity_refuses_write_up_and_allows_read_down() {
        const LOW: u32 = 0x1000;
        const MEDIUM: u32 = 0x2000;
        const HIGH: u32 = 0x3000;
        let all = [ace(0, 0, GenericMapping::FILE.all, &world())];
        let high = labelled(&other(), Some(&all), 0, NO_WRITE_UP, HIGH);
        let medium = token_at(MEDIUM);
        // A higher-integrity object refuses every write-class right to a
        // lower-integrity token, while read, execute and synchronize pass.
        for write in [
            FILE_WRITE_DATA,
            FILE_APPEND_DATA,
            FILE_WRITE_EA,
            FILE_WRITE_ATTRIBUTES,
            DELETE,
            WRITE_DAC,
            WRITE_OWNER,
        ] {
            assert_eq!(check(&high, &medium, write), DENIED, "write {write:#x}");
        }
        for read in [
            FILE_READ_DATA,
            FILE_READ_EA,
            FILE_READ_ATTRIBUTES,
            FILE_EXECUTE,
            READ_CONTROL,
            0x0010_0000,
        ] {
            assert_eq!(check(&high, &medium, read), granted(read), "read {read:#x}");
        }
        let refused = FILE_WRITE_DATA
            | FILE_APPEND_DATA
            | FILE_DELETE_CHILD
            | FILE_WRITE_EA
            | FILE_WRITE_ATTRIBUTES
            | DELETE
            | WRITE_DAC
            | WRITE_OWNER;
        assert_eq!(
            check(&high, &medium, MAXIMUM_ALLOWED),
            granted(GenericMapping::FILE.all & !refused)
        );
        // Equal or higher integrity writes, and a lower object accepts a
        // higher token.
        assert_eq!(
            check(&high, &token_at(HIGH), FILE_WRITE_DATA),
            granted(FILE_WRITE_DATA)
        );
        let low = labelled(&other(), Some(&all), 0, NO_WRITE_UP, LOW);
        assert_eq!(
            check(&low, &medium, FILE_WRITE_DATA),
            granted(FILE_WRITE_DATA)
        );
    }

    #[test]
    fn unlabelled_objects_are_medium_integrity() {
        const LOW: u32 = 0x1000;
        const MEDIUM: u32 = 0x2000;
        let unlabelled = descriptor(&other(), Some(&[ace(0, 0, 0x3, &world())]), None);
        assert_eq!(check(&unlabelled, &token_at(LOW), FILE_WRITE_DATA), DENIED);
        assert_eq!(
            check(&unlabelled, &token_at(LOW), FILE_READ_DATA),
            granted(FILE_READ_DATA)
        );
        assert_eq!(
            check(&unlabelled, &token_at(MEDIUM), FILE_WRITE_DATA),
            granted(FILE_WRITE_DATA)
        );
        // A token with no integrity SID is medium too.
        assert_eq!(
            check(&unlabelled, &token(), FILE_WRITE_DATA),
            granted(FILE_WRITE_DATA)
        );
    }

    #[test]
    fn mandatory_integrity_honours_its_read_execute_and_inherit_only_policies() {
        const LOW: u32 = 0x1000;
        const MEDIUM: u32 = 0x2000;
        const HIGH: u32 = 0x3000;
        let all = [ace(0, 0, 0x27, &world())];
        let medium = token_at(MEDIUM);
        let no_read = labelled(&other(), Some(&all), 0, NO_READ_UP, HIGH);
        assert_eq!(check(&no_read, &medium, FILE_READ_DATA), DENIED);
        assert_eq!(
            check(&no_read, &medium, FILE_EXECUTE),
            granted(FILE_EXECUTE)
        );
        // The token's own NO_WRITE_UP refuses write-up even when the label
        // only refuses read-up.
        assert_eq!(check(&no_read, &medium, FILE_WRITE_DATA), DENIED);
        let no_execute = labelled(&other(), Some(&all), 0, NO_EXECUTE_UP, HIGH);
        assert_eq!(check(&no_execute, &medium, FILE_EXECUTE), DENIED);
        assert_eq!(
            check(&no_execute, &medium, FILE_READ_DATA),
            granted(FILE_READ_DATA)
        );
        assert_eq!(check(&no_execute, &medium, FILE_WRITE_DATA), DENIED);
        // An inherit-only label is not this object's label: the object
        // defaults to medium with no-write-up.
        let inherited = labelled(&other(), Some(&all), INHERIT_ONLY_ACE, NO_READ_UP, HIGH);
        assert_eq!(
            check(&inherited, &token_at(LOW), FILE_READ_DATA),
            granted(FILE_READ_DATA)
        );
        assert_eq!(check(&inherited, &token_at(LOW), FILE_WRITE_DATA), DENIED);
        assert_eq!(
            check(&inherited, &medium, FILE_WRITE_DATA),
            granted(FILE_WRITE_DATA)
        );
    }

    #[test]
    fn token_mandatory_policy_refuses_write_up_to_a_higher_label() {
        const LOW: u32 = 0x1000;
        const MEDIUM: u32 = 0x2000;
        const HIGH: u32 = 0x3000;
        let all = [ace(0, 0, 0x27, &world())];
        // The label itself only refuses read-up, but the token policy refuses
        // write-up too while the token is below the object's integrity level.
        let read_denied = labelled(&other(), Some(&all), 0, NO_READ_UP, HIGH);
        let mut medium = token_at(MEDIUM);
        medium.mandatory_policy = TOKEN_MANDATORY_POLICY_NO_WRITE_UP;
        assert_eq!(check(&read_denied, &medium, FILE_WRITE_DATA), DENIED);
        assert_eq!(check(&read_denied, &medium, FILE_READ_DATA), DENIED);
        let refused = FILE_WRITE_DATA
            | FILE_APPEND_DATA
            | FILE_WRITE_EA
            | FILE_WRITE_ATTRIBUTES
            | DELETE
            | WRITE_DAC
            | WRITE_OWNER
            | FILE_READ_DATA
            | FILE_READ_EA
            | FILE_READ_ATTRIBUTES
            | READ_CONTROL;
        assert_eq!(
            check(&read_denied, &medium, MAXIMUM_ALLOWED),
            granted(0x27 & !refused)
        );
        assert_eq!(
            explained(&read_denied, &medium, FILE_READ_DATA | FILE_WRITE_DATA),
            vec![
                (FILE_READ_DATA, Source::MandatoryLabel { ace_index: 0 }),
                (FILE_WRITE_DATA, Source::MandatoryLabel { ace_index: 0 }),
            ]
        );
        // With the token policy off the object's label policy is not consulted.
        let mut permissive = token_at(MEDIUM);
        permissive.mandatory_policy = TOKEN_MANDATORY_POLICY_OFF;
        assert_eq!(
            check(&read_denied, &permissive, FILE_WRITE_DATA),
            granted(FILE_WRITE_DATA)
        );
        assert_eq!(
            check(&read_denied, &permissive, FILE_READ_DATA),
            granted(FILE_READ_DATA)
        );
        // A token at or above the object's label is not restricted.
        let mut equal = token_at(HIGH);
        equal.mandatory_policy = TOKEN_MANDATORY_POLICY_NO_WRITE_UP;
        assert_eq!(
            check(&read_denied, &equal, FILE_WRITE_DATA),
            granted(FILE_WRITE_DATA)
        );
        // The token policy also refuses write-up to an unlabelled object,
        // whose implicit medium label is above a low token.
        let unlabelled = descriptor(&other(), Some(&all), None);
        let mut low = token_at(LOW);
        low.mandatory_policy = TOKEN_MANDATORY_POLICY_NO_WRITE_UP;
        assert_eq!(check(&unlabelled, &low, FILE_WRITE_DATA), DENIED);
        assert_eq!(
            check(&unlabelled, &low, FILE_READ_DATA),
            granted(FILE_READ_DATA)
        );
    }

    #[test]
    fn token_mandatory_policy_off_and_new_process_min_disable_the_mandatory_check() {
        const MEDIUM: u32 = 0x2000;
        const HIGH: u32 = 0x3000;
        let all = [ace(0, 0, 0x27, &world())];
        let high = labelled(
            &other(),
            Some(&all),
            0,
            NO_WRITE_UP | NO_READ_UP | NO_EXECUTE_UP,
            HIGH,
        );
        // [MS-DTYP] 2.5.3.3: Token.MandatoryPolicy OFF or NEW_PROCESS_MIN
        // allows GENERIC_ALL and returns without consulting the object label.
        for policy in [
            TOKEN_MANDATORY_POLICY_OFF,
            TOKEN_MANDATORY_POLICY_NEW_PROCESS_MIN,
        ] {
            let mut token = token_at(MEDIUM);
            token.mandatory_policy = policy;
            assert_eq!(
                check(&high, &token, FILE_WRITE_DATA),
                granted(FILE_WRITE_DATA),
                "policy {policy:#x}"
            );
            assert_eq!(
                check(&high, &token, FILE_READ_DATA),
                granted(FILE_READ_DATA),
                "policy {policy:#x}"
            );
            assert_eq!(
                check(&high, &token, FILE_EXECUTE),
                granted(FILE_EXECUTE),
                "policy {policy:#x}"
            );
        }
    }

    #[test]
    fn mandatory_integrity_refuses_delete_child_write_up_on_a_null_dacl() {
        const MEDIUM: u32 = 0x2000;
        const HIGH: u32 = 0x3000;
        let null_dacl = labelled(&user(), None, 0, NO_WRITE_UP, HIGH);
        assert_eq!(check(&null_dacl, &token_at(MEDIUM), 0x40), DENIED);
    }

    #[test]
    fn mandatory_integrity_refuses_a_null_dacl_and_an_owner_right_by_policy() {
        const MEDIUM: u32 = 0x2000;
        const HIGH: u32 = 0x3000;
        let null_dacl = labelled(&user(), None, 0, NO_WRITE_UP, HIGH);
        let medium = token_at(MEDIUM);
        assert_eq!(
            check(&null_dacl, &medium, FILE_READ_DATA),
            granted(FILE_READ_DATA)
        );
        assert_eq!(check(&null_dacl, &medium, FILE_WRITE_DATA), DENIED);
        assert_eq!(check(&null_dacl, &medium, WRITE_DAC), DENIED);
    }

    #[test]
    fn explain_names_the_mandatory_label_that_denies_write_up() {
        const MEDIUM: u32 = 0x2000;
        const HIGH: u32 = 0x3000;
        let sd = labelled(
            &other(),
            Some(&[ace(0, 0, 0x3, &world())]),
            0,
            NO_WRITE_UP,
            HIGH,
        );
        assert_eq!(
            explained(&sd, &token_at(MEDIUM), 0x3),
            vec![
                (0x1, Source::Allow { ace_index: 0 }),
                (0x2, Source::MandatoryLabel { ace_index: 0 }),
            ]
        );
    }

    #[test]
    fn host_identity_conveys_nothing_without_the_token_saying_so() {
        // A token with no groups and no privileges, as root would hold if root
        // implied nothing: an ACE for Administrators does not apply.
        let bare = Token {
            user: user(),
            groups: vec![],
            mandatory_policy: 0,
            privileges: Privileges::default(),
        };
        let sd = descriptor(
            &other(),
            Some(&[ace(0, 0, GenericMapping::FILE.all, &admins())]),
            None,
        );
        assert_eq!(check(&sd, &bare, 0x1), DENIED);
    }

    fn explained(bytes: &[u8], token: &Token, desired: u32) -> Vec<(u32, Source)> {
        let sd = SecurityDescriptor::parse(bytes).expect("test descriptor parses");
        explain(&sd, token, desired, &GenericMapping::FILE)
            .expect("explained")
            .into_iter()
            .map(|e| (e.right, e.source))
            .collect()
    }

    #[test]
    fn each_right_is_explained_by_the_ace_that_decides_it() {
        // ACE 0 denies 0x1 to Everyone, ACE 1 grants 0x3 to Everyone, ACE 2
        // (another SID) would grant 0x4 but does not apply.
        let sd = descriptor(
            &other(),
            Some(&[
                ace(1, 0, 0x1, &world()),
                ace(0, 0, 0x3, &world()),
                ace(0, 0, 0x4, &other()),
            ]),
            None,
        );
        assert_eq!(
            explained(&sd, &token(), 0x7),
            vec![
                (0x1, Source::Deny { ace_index: 0 }),
                (0x2, Source::Allow { ace_index: 1 }),
                (0x4, Source::Unmatched),
            ]
        );
    }

    #[test]
    fn an_earlier_allow_wins_over_a_later_deny_and_inherit_only_keeps_its_index() {
        let sd = descriptor(
            &other(),
            Some(&[
                ace(0, INHERIT_ONLY_ACE, 0x1, &world()),
                ace(0, 0, 0x1, &world()),
                ace(1, 0, 0x3, &world()),
            ]),
            None,
        );
        assert_eq!(
            explained(&sd, &token(), 0x3),
            vec![
                (0x1, Source::Allow { ace_index: 1 }),
                (0x2, Source::Deny { ace_index: 2 }),
            ]
        );
    }

    #[test]
    fn owner_privileges_and_a_null_dacl_are_named() {
        let mut t = token();
        t.privileges.take_ownership = true;
        let empty = descriptor(&user(), Some(&[]), None);
        assert_eq!(
            explained(&empty, &t, READ_CONTROL | WRITE_DAC | WRITE_OWNER | DELETE),
            vec![
                (DELETE, Source::Unmatched),
                (READ_CONTROL, Source::Owner),
                (WRITE_DAC, Source::Owner),
                (WRITE_OWNER, Source::TakeOwnershipPrivilege),
            ]
        );
        // MAXIMUM_ALLOWED does not bring in a right only a privilege grants.
        let all = explained(&empty, &t, MAXIMUM_ALLOWED);
        assert!(all.contains(&(WRITE_OWNER, Source::Unmatched)));
        assert!(!all
            .iter()
            .any(|&(_, s)| s == Source::TakeOwnershipPrivilege));
        assert!(explained(&empty, &t, MAXIMUM_ALLOWED | WRITE_OWNER)
            .contains(&(WRITE_OWNER, Source::TakeOwnershipPrivilege)));
        // OWNER RIGHTS takes the owner's implicit rights away.
        let owner_rights = descriptor(
            &user(),
            Some(&[ace(0, 0, READ_CONTROL, &OWNER_RIGHTS)]),
            None,
        );
        assert_eq!(
            explained(&owner_rights, &token(), READ_CONTROL | WRITE_DAC),
            vec![
                (READ_CONTROL, Source::Allow { ace_index: 0 }),
                (WRITE_DAC, Source::Unmatched),
            ]
        );
        let null = descriptor(&other(), None, None);
        assert_eq!(
            explained(&null, &token(), 0x1),
            vec![(0x1, Source::NullDacl)]
        );
        let mut s = token();
        s.privileges.security = true;
        assert_eq!(
            explained(&null, &s, ACCESS_SYSTEM_SECURITY),
            vec![(ACCESS_SYSTEM_SECURITY, Source::SecurityPrivilege)]
        );
    }

    #[test]
    fn generic_and_maximum_requests_are_explained_right_by_right() {
        // The request's generic bits are mapped; an ACE's mask is read as stored.
        let read = GenericMapping::FILE.map(GENERIC_READ);
        let sd = descriptor(&other(), Some(&[ace(0, 0, read, &world())]), None);
        let got = explained(&sd, &token(), GENERIC_READ);
        assert_eq!(got.iter().fold(0, |m, (r, _)| m | r), read);
        assert!(got
            .iter()
            .all(|(_, s)| *s == Source::Allow { ace_index: 0 }));
        let max = explained(&sd, &token(), MAXIMUM_ALLOWED);
        assert_eq!(
            max.iter().fold(0, |m, (r, _)| m | r),
            GenericMapping::FILE.all
        );
        let granted_bits = max
            .iter()
            .filter(|(_, s)| s.grants())
            .fold(0, |m, (r, _)| m | r);
        assert_eq!(check(&sd, &token(), MAXIMUM_ALLOWED), granted(granted_bits));
    }

    #[test]
    fn explanation_agrees_with_the_decision_and_refuses_what_it_refuses() {
        let cases = [
            descriptor(
                &other(),
                Some(&[ace(1, 0, 0x1, &world()), ace(0, 0, 0x3, &world())]),
                None,
            ),
            descriptor(
                &other(),
                Some(&[ace(1, 0, 0x2, &admins()), ace(0, 0, 0x7, &world())]),
                None,
            ),
            descriptor(&user(), Some(&[ace(1, 0, WRITE_DAC, &world())]), None),
            descriptor(&other(), Some(&[]), None),
            descriptor(&other(), None, None),
        ];
        for sd_bytes in &cases {
            for desired in [0x1, 0x2, 0x3, 0x7, READ_CONTROL | WRITE_DAC, GENERIC_ALL] {
                let ex = explained(sd_bytes, &token(), desired);
                let all_granted = ex.iter().all(|(_, s)| s.grants());
                assert_eq!(
                    check(sd_bytes, &token(), desired).unwrap().allowed,
                    all_granted
                );
            }
        }
        let callback = descriptor(&other(), Some(&[ace(0x09, 0, 0x1, &world())]), None);
        let sd = SecurityDescriptor::parse(&callback).unwrap();
        assert!(matches!(
            explain(&sd, &token(), 0x1, &GenericMapping::FILE),
            Err(AccessError::Unsupported { ace_index: 0, .. })
        ));
    }

    fn created(
        parent: &[u8],
        creator: Option<&[u8]>,
        object: NewObject,
        owner: &[u8],
        group: &[u8],
    ) -> Vec<u8> {
        let p = SecurityDescriptor::parse(parent).expect("parent parses");
        let c = creator.map(|b| SecurityDescriptor::parse(b).expect("creator parses"));
        created_descriptor(&p, c.as_ref(), object, owner, group, &GenericMapping::FILE)
            .expect("descriptor is created")
    }

    fn dacl_aces(sd: &SecurityDescriptor<'_>) -> Vec<OwnedAce> {
        sd.dacl()
            .map(|a| OwnedAcl::from_acl(a).aces)
            .unwrap_or_default()
    }

    fn ace_sid(ace: &OwnedAce) -> Vec<u8> {
        match &ace.body {
            AceBody::Fields { sid, .. } => sid.clone(),
            AceBody::Raw(_) => panic!("expected decoded ACE fields"),
        }
    }

    fn ace_mask(ace: &OwnedAce) -> u32 {
        match &ace.body {
            AceBody::Fields { mask, .. } => *mask,
            AceBody::Raw(_) => panic!("expected decoded ACE fields"),
        }
    }

    #[test]
    fn a_new_file_inherits_object_inherit_aces_with_creator_and_generic_mapping() {
        let parent = descriptor(
            &other(),
            Some(&[
                ace(0, CONTAINER_INHERIT_ACE, 0x1, &world()),
                ace(0, OBJECT_INHERIT_ACE, GENERIC_READ, &world()),
                ace(
                    1,
                    OBJECT_INHERIT_ACE | NO_PROPAGATE_INHERIT_ACE,
                    DELETE,
                    &world(),
                ),
                ace(
                    0,
                    OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
                    0x1,
                    &CREATOR_OWNER,
                ),
            ]),
            None,
        );
        let child_bytes = created(&parent, None, NewObject::File, &user(), &sid(&[18], 5));
        let child = SecurityDescriptor::parse(&child_bytes).expect("created descriptor parses");
        let aces = dacl_aces(&child);
        assert_eq!(
            aces.len(),
            3,
            "the container-inherit-only ACE is not inherited"
        );
        assert_eq!(aces[0].flags, INHERITED_ACE);
        assert_eq!(ace_mask(&aces[0]), GenericMapping::FILE.read);
        assert_eq!(ace_sid(&aces[0]), world());
        assert_eq!(aces[1].flags, INHERITED_ACE);
        assert_eq!(ace_mask(&aces[1]), DELETE);
        assert_eq!(aces[2].flags, INHERITED_ACE);
        assert_eq!(ace_sid(&aces[2]), user(), "CREATOR OWNER becomes the owner");
        // The effective inherited ACE decides for the child itself.
        assert_eq!(
            access_check(
                &child,
                &token(),
                GenericMapping::FILE.read,
                &GenericMapping::FILE
            )
            .expect("decided"),
            Decision {
                granted: GenericMapping::FILE.read,
                allowed: true
            }
        );
        assert_eq!(child.owner.expect("owner").as_bytes(), user());
    }

    #[test]
    fn a_new_directory_inherits_container_flags_and_passes_them_on() {
        let parent = descriptor(
            &other(),
            Some(&[
                ace(0, CONTAINER_INHERIT_ACE, 0x2, &world()),
                ace(0, CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE, 0x4, &world()),
                ace(
                    0,
                    CONTAINER_INHERIT_ACE | NO_PROPAGATE_INHERIT_ACE,
                    0x100,
                    &world(),
                ),
                ace(0, OBJECT_INHERIT_ACE | INHERIT_ONLY_ACE, 0x1, &world()),
                ace(
                    0,
                    OBJECT_INHERIT_ACE | NO_PROPAGATE_INHERIT_ACE,
                    0x100,
                    &world(),
                ),
            ]),
            None,
        );
        let created_bytes = created(&parent, None, NewObject::Directory, &user(), &sid(&[18], 5));
        let directory =
            SecurityDescriptor::parse(&created_bytes).expect("created descriptor parses");
        let aces = dacl_aces(&directory);
        assert_eq!(aces.len(), 4);
        assert_eq!(aces[0].flags, INHERITED_ACE | CONTAINER_INHERIT_ACE);
        assert_eq!(
            aces[1].flags,
            INHERITED_ACE | CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE
        );
        assert_eq!(aces[2].flags, INHERITED_ACE);
        assert_eq!(
            aces[3].flags,
            INHERITED_ACE | INHERIT_ONLY_ACE | OBJECT_INHERIT_ACE
        );
        // The inherit-only ACE does not decide access here, but a file in this
        // directory inherits it as an effective ACE.
        assert_eq!(
            access_check(&directory, &token(), 0x1, &GenericMapping::FILE).expect("decided"),
            Decision {
                granted: 0,
                allowed: false
            }
        );
        let directory_bytes = directory.as_bytes().to_vec();
        let file_bytes = created(
            &directory_bytes,
            None,
            NewObject::File,
            &user(),
            &sid(&[18], 5),
        );
        let file = SecurityDescriptor::parse(&file_bytes).expect("created descriptor parses");
        let file_aces = dacl_aces(&file);
        assert_eq!(
            file_aces.last().expect("inherited ACE").flags,
            INHERITED_ACE
        );
        assert_eq!(
            access_check(&file, &token(), 0x1, &GenericMapping::FILE).expect("decided"),
            Decision {
                granted: 0x1,
                allowed: true
            }
        );
    }

    #[test]
    fn a_creators_protected_dacl_and_sacl_keep_the_parents_aces_out() {
        const HIGH: u32 = 0x3000;
        const MEDIUM: u32 = 0x2000;
        let parent = descriptor(
            &other(),
            Some(&[ace(
                0,
                OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
                0x1,
                &world(),
            )]),
            Some(&[ace(
                0x11,
                OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
                NO_WRITE_UP,
                &sid(&[HIGH], 16),
            )]),
        );
        let mut explicit = descriptor(&user(), Some(&[ace(0, 0, 0x2, &user())]), Some(&[]));
        explicit[2..4].copy_from_slice(
            &(0x8000u16 | 0x0004 | 0x0010 | DACL_PROTECTED | SACL_PROTECTED).to_le_bytes(),
        );
        let protected_bytes = created(
            &parent,
            Some(&explicit),
            NewObject::File,
            &other(),
            &sid(&[18], 5),
        );
        let protected =
            SecurityDescriptor::parse(&protected_bytes).expect("created descriptor parses");
        assert_ne!(protected.header.control & DACL_PROTECTED, 0);
        assert_ne!(protected.header.control & SACL_PROTECTED, 0);
        let aces = dacl_aces(&protected);
        assert_eq!(aces.len(), 1, "the parent ACE is kept out");
        assert_eq!(ace_mask(&aces[0]), 0x2);
        assert_eq!(
            access_check(
                &protected,
                &token_at(MEDIUM),
                FILE_WRITE_DATA,
                &GenericMapping::FILE
            )
            .expect("decided"),
            Decision {
                granted: 0x2,
                allowed: true
            },
            "the parent's high label was not inherited"
        );
        let mut unprotected = explicit.clone();
        unprotected[2..4].copy_from_slice(&(0x8000u16 | 0x0004 | 0x0010).to_le_bytes());
        let child_bytes = created(
            &parent,
            Some(&unprotected),
            NewObject::File,
            &other(),
            &sid(&[18], 5),
        );
        let child = SecurityDescriptor::parse(&child_bytes).expect("created descriptor parses");
        assert_eq!(child.header.control & (DACL_PROTECTED | SACL_PROTECTED), 0);
        let aces = dacl_aces(&child);
        assert_eq!(aces.len(), 2, "the explicit ACE precedes the inherited one");
        assert_eq!(aces[0].flags, 0);
        assert_eq!(aces[1].flags, INHERITED_ACE);
        assert_eq!(ace_mask(&aces[1]), 0x1);
        assert_eq!(
            access_check(
                &child,
                &token_at(MEDIUM),
                FILE_WRITE_DATA,
                &GenericMapping::FILE
            )
            .expect("decided"),
            Decision {
                granted: 0,
                allowed: false
            },
            "the inherited high label refuses write-up"
        );
    }

    #[test]
    fn each_operation_requires_its_windows_rights() {
        assert_eq!(required_access(Operation::Traverse), FILE_EXECUTE);
        assert_eq!(
            required_access(Operation::Read),
            FILE_READ_DATA | FILE_READ_EA | FILE_READ_ATTRIBUTES
        );
        assert_eq!(
            required_access(Operation::Write),
            FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES
        );
        assert_eq!(required_access(Operation::CreateFile), FILE_WRITE_DATA);
        assert_eq!(
            required_access(Operation::CreateDirectory),
            FILE_APPEND_DATA
        );
        assert_eq!(required_access(Operation::Delete), DELETE);
        assert_eq!(required_access(Operation::Rename), DELETE);
        assert_eq!(required_access(Operation::EditAcl), WRITE_DAC);
        assert_eq!(required_access(Operation::EditOwner), WRITE_OWNER);
    }

    #[test]
    fn each_operation_is_decided_by_its_rights_and_host_identity_conveys_nothing() {
        let sd = descriptor(
            &other(),
            Some(&[ace(0, 0, GenericMapping::FILE.all, &world())]),
            None,
        );
        let parsed = SecurityDescriptor::parse(&sd).expect("descriptor parses");
        for op in [
            Operation::Traverse,
            Operation::Read,
            Operation::Write,
            Operation::CreateFile,
            Operation::CreateDirectory,
            Operation::Delete,
            Operation::Rename,
            Operation::EditAcl,
            Operation::EditOwner,
        ] {
            let decision = access_check_operation(&parsed, &token(), op).expect("decided");
            assert!(decision.allowed, "{op:?} is allowed by all file rights");
            assert_eq!(decision.granted, required_access(op));
        }
        // Administrators-only rights do not apply to a bare token: the host
        // root or Administrator identity conveys nothing by itself.
        let admin_only = descriptor(
            &other(),
            Some(&[ace(0, 0, GenericMapping::FILE.all, &admins())]),
            None,
        );
        let admin_sd = SecurityDescriptor::parse(&admin_only).expect("descriptor parses");
        let bare = Token {
            user: user(),
            groups: vec![],
            mandatory_policy: 0,
            privileges: Privileges::default(),
        };
        assert!(
            !access_check_operation(&admin_sd, &bare, Operation::Read)
                .expect("decided")
                .allowed
        );
        // WRITE_OWNER comes from the privilege when no ACE grants it, and
        // DELETE is refused without an ACE or the owner's implicit rights.
        let empty = descriptor(&other(), Some(&[]), None);
        let empty_sd = SecurityDescriptor::parse(&empty).expect("descriptor parses");
        assert!(
            !access_check_operation(&empty_sd, &token(), Operation::EditAcl)
                .expect("decided")
                .allowed
        );
        assert!(
            !access_check_operation(&empty_sd, &token(), Operation::Delete)
                .expect("decided")
                .allowed
        );
        let mut owner = token();
        owner.privileges.take_ownership = true;
        assert!(
            access_check_operation(&empty_sd, &owner, Operation::EditOwner)
                .expect("decided")
                .allowed
        );
        // Rename needs DELETE on the object and CreateFile on its target.
        let delete_only = descriptor(&other(), Some(&[ace(0, 0, DELETE, &world())]), None);
        let delete_sd = SecurityDescriptor::parse(&delete_only).expect("descriptor parses");
        assert!(
            access_check_operation(&delete_sd, &token(), Operation::Rename)
                .expect("decided")
                .allowed
        );
        assert!(
            !access_check_operation(&delete_sd, &token(), Operation::CreateFile)
                .expect("decided")
                .allowed
        );
    }

    #[test]
    fn an_unknown_mandatory_policy_is_refused() {
        const MEDIUM: u32 = 0x2000;
        let sd = descriptor(&other(), Some(&[ace(0, 0, 0x2, &world())]), None);
        let mut unknown_token = token();
        unknown_token.mandatory_policy = 0x4;
        assert!(
            check(&sd, &unknown_token, FILE_WRITE_DATA).is_err(),
            "an unknown token mandatory policy is refused"
        );
        let unknown_label = labelled(
            &other(),
            Some(&[ace(0, 0, 0x2, &world())]),
            0,
            NO_WRITE_UP | NO_READ_UP | NO_EXECUTE_UP | 0x8,
            MEDIUM,
        );
        assert!(
            check(&unknown_label, &token_at(MEDIUM), FILE_WRITE_DATA).is_err(),
            "an unknown object label policy is refused"
        );
    }
}
