//! `rust-ntfs security-edit` — edit a file's stored security descriptor
//! through `descriptor_edit::plan_io`/`write_io`.

use fs_ntfs::block_io::{BlockIo, PathIo};
use fs_ntfs::descriptor_edit::{plan_io, write_io, Edit, ACCESS_ALLOWED, ACCESS_DENIED};
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "\
Usage: rust-ntfs security-edit <image> <path> [edit ...]

Plans an edit to <path>'s stored security descriptor as Windows reads
it (its own $SECURITY_DESCRIPTOR or its security id in $Secure:$SII),
refuses a stale preview, and writes the edited descriptor through
$Secure so the file's security id points at it.

Edits, applied in the order given (at least one is required):
  --owner SID
  --group SID
  --dacl-protected true|false
  --insert-ace INDEX:KIND:FLAGS:MASK:SID
      Insert an allow or deny DACL ACE at INDEX (0 is first).
      KIND is allow or deny; FLAGS and MASK are decimal or 0x hex.
  --remove-ace INDEX

A SID is S-1-... text or sid:<hex> bytes.
Prints `before <hex>`, `after <hex>`, and the file's security id.

Examples:
  rust-ntfs security-edit vol.img /f --group S-1-5-18 --dacl-protected true
  rust-ntfs security-edit vol.img /f --insert-ace 0:deny:0:2:S-1-1-0
";

pub fn run(args: Vec<String>) -> ExitCode {
    crate::cli::finish("security-edit", run_inner(args))
}

fn run_inner(args: Vec<String>) -> Result<(), crate::cli::CliError> {
    if crate::cli::asked_for_help(&args, USAGE) {
        return Ok(());
    }
    if args.len() < 2 {
        return Err(usage(format!(
            "expected <image> <path> and at least one edit, got {} argument(s)",
            args.len()
        )));
    }
    let image = args[0].clone();
    let path = args[1].clone();
    let mut edits = Vec::new();
    let mut i = 2;
    while i < args.len() {
        let flag = args[i].clone();
        i += 1;
        match flag.as_str() {
            "--owner" => {
                let value = take(&args, &mut i, "--owner")?;
                edits.push(Edit::SetOwner(parse_sid(&value).ok_or_else(|| {
                    usage(format!("owner {value:?} is neither S-1-... nor sid:<hex>"))
                })?));
            }
            "--group" => {
                let value = take(&args, &mut i, "--group")?;
                edits.push(Edit::SetGroup(parse_sid(&value).ok_or_else(|| {
                    usage(format!("group {value:?} is neither S-1-... nor sid:<hex>"))
                })?));
            }
            "--dacl-protected" => {
                let value = take(&args, &mut i, "--dacl-protected")?;
                let on = match value.as_str() {
                    "true" => true,
                    "false" => false,
                    _ => {
                        return Err(usage(format!(
                            "--dacl-protected {value:?} is neither true nor false"
                        )))
                    }
                };
                edits.push(Edit::SetDaclProtected(on));
            }
            "--insert-ace" => {
                let value = take(&args, &mut i, "--insert-ace")?;
                let mut fields = value.splitn(5, ':');
                let index = fields.next().and_then(|s| s.parse::<usize>().ok());
                let kind = fields.next();
                let flags = fields.next().and_then(parse_u32);
                let mask = fields.next().and_then(parse_u32);
                let sid = fields.next().and_then(parse_sid);
                let (Some(index), Some(kind), Some(flags), Some(mask), Some(sid)) =
                    (index, kind, flags, mask, sid)
                else {
                    return Err(usage(format!(
                        "--insert-ace {value:?} is not INDEX:KIND:FLAGS:MASK:SID"
                    )));
                };
                let ace_type = match kind {
                    "allow" => ACCESS_ALLOWED,
                    "deny" => ACCESS_DENIED,
                    _ => {
                        return Err(usage(format!(
                            "--insert-ace kind {kind:?} is neither allow nor deny"
                        )))
                    }
                };
                let flags = u8::try_from(flags).map_err(|_| {
                    usage(format!("--insert-ace flags {flags:#x} do not fit a byte"))
                })?;
                edits.push(Edit::InsertDaclAce {
                    index,
                    ace_type,
                    flags,
                    mask,
                    sid,
                });
            }
            "--remove-ace" => {
                let value = take(&args, &mut i, "--remove-ace")?;
                let index = value
                    .parse::<usize>()
                    .map_err(|_| usage(format!("--remove-ace index {value:?} is not a number")))?;
                edits.push(Edit::RemoveDaclAce { index });
            }
            other => {
                return Err(usage(format!("unknown flag {other:?}")));
            }
        }
    }
    if edits.is_empty() {
        return Err(usage("no edits given".to_string()));
    }

    let mut io = PathIo::open_rw(Path::new(&image)).map_err(|e| format!("open {image}: {e}"))?;
    fs_ntfs::fsck::prepare_rw_mount_io(&mut io).map_err(|e| format!("prepare {image}: {e}"))?;
    fs_ntfs::fsck::retire_usn_journal_io(&mut io)
        .map_err(|e| format!("retire the change journal on {image}: {e}"))?;
    let planned = plan_io(&mut io, &path, &edits).map_err(|e| format!("plan {path}: {e:?}"))?;
    let id = write_io(&mut io, &path, &planned).map_err(|e| format!("write {path}: {e:?}"))?;
    io.sync().map_err(|e| format!("sync {image}: {e}"))?;
    println!("before {}", hex(planned.before()));
    println!("after {}", hex(planned.after()));
    println!("gave {path} security id {id:#x}");
    Ok(())
}

fn usage(message: String) -> crate::cli::CliError {
    crate::cli::CliError::Usage(format!("{message}\n\n{USAGE}"))
}

fn take(args: &[String], at: &mut usize, flag: &str) -> Result<String, crate::cli::CliError> {
    if *at >= args.len() {
        return Err(usage(format!("{flag} requires a value")));
    }
    let value = args[*at].clone();
    *at += 1;
    Ok(value)
}

fn parse_u32(text: &str) -> Option<u32> {
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

fn parse_sid(text: &str) -> Option<Vec<u8>> {
    if let Some(hex) = text.strip_prefix("sid:") {
        if hex.is_empty() || !hex.len().is_multiple_of(2) || !hex.is_ascii() {
            return None;
        }
        return (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
            .collect();
    }
    let mut parts = text.split('-');
    if !parts.next()?.eq_ignore_ascii_case("S") {
        return None;
    }
    let revision = parts.next()?.parse::<u8>().ok()?;
    if revision != 1 {
        return None;
    }
    let authority_text = parts.next()?;
    let authority = match authority_text
        .strip_prefix("0x")
        .or_else(|| authority_text.strip_prefix("0X"))
    {
        Some(hex) => u64::from_str_radix(hex, 16).ok()?,
        None => authority_text.parse::<u64>().ok()?,
    };
    if authority > 0x0000_ffff_ffff_ffff {
        return None;
    }
    let mut subs = Vec::new();
    for part in parts {
        subs.push(part.parse::<u32>().ok()?);
    }
    if subs.len() > 15 {
        return None;
    }
    let mut out = vec![revision, subs.len() as u8];
    out.extend_from_slice(&authority.to_be_bytes()[2..8]);
    for sub in subs {
        out.extend_from_slice(&sub.to_le_bytes());
    }
    Some(out)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
