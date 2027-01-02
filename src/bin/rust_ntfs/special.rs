//! `rust-ntfs special` — create a WSL special file or whiteout.

use fs_ntfs::facade::Filesystem;
use fs_ntfs::unix_metadata::SpecialKind;
use std::process::ExitCode;

const USAGE: &str = "\
Usage: rust-ntfs special <image> <parent-dir> <basename> <kind> [options]

Creates a WSL special file in `<parent-dir>` with the reparse tag, explicit
`$LXMOD` mode and, for a device, 4-byte `$LXDEV` device number.

Kinds:
  fifo        a FIFO
  socket      a Unix-domain socket
  character   a character device (alias: char)
  block       a block device
  whiteout    a whiteout: a character device 0:0 with no permission bits

Options:
  --mode OCTAL     Permission bits (or type and permission bits matching the
                   kind). Default: 0644, or 0 for a whiteout.
  --major N        Device major number, decimal or 0x hex. Default: 0.
  --minor N        Device minor number, decimal or 0x hex. Default: 0.

Examples:
  rust-ntfs special vol.img / fifo fifo --mode 0640
  rust-ntfs special vol.img / tty character --mode 0600 --major 1 --minor 3
  rust-ntfs special vol.img / whiteout whiteout
";

pub fn run(args: Vec<String>) -> ExitCode {
    crate::cli::finish("special", run_inner(args))
}

fn run_inner(args: Vec<String>) -> Result<(), crate::cli::CliError> {
    if crate::cli::asked_for_help(&args, USAGE) {
        return Ok(());
    }
    let mut positional = Vec::new();
    let mut mode: Option<u32> = None;
    let mut major: Option<u32> = None;
    let mut minor: Option<u32> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].clone();
        i += 1;
        match arg.as_str() {
            "--mode" => {
                let value = take(&args, &mut i, "--mode")?;
                mode = Some(
                    parse_octal(&value)
                        .ok_or_else(|| usage(format!("--mode {value:?} is not an octal mode")))?,
                );
            }
            "--major" => {
                let value = take(&args, &mut i, "--major")?;
                major =
                    Some(parse_u32(&value).ok_or_else(|| {
                        usage(format!("--major {value:?} is not a 32-bit number"))
                    })?);
            }
            "--minor" => {
                let value = take(&args, &mut i, "--minor")?;
                minor =
                    Some(parse_u32(&value).ok_or_else(|| {
                        usage(format!("--minor {value:?} is not a 32-bit number"))
                    })?);
            }
            "--" => {
                positional.extend(args[i..].iter().cloned());
                break;
            }
            other if other.starts_with('-') && other.len() > 1 => {
                return Err(usage(format!("unknown flag {other:?}")));
            }
            _ => positional.push(arg),
        }
    }
    if positional.len() != 4 {
        return Err(usage(format!(
            "expected <image> <parent-dir> <basename> <kind>, got {} argument(s)",
            positional.len()
        )));
    }
    let (image, parent, basename, kind_text) = (
        &positional[0],
        &positional[1],
        &positional[2],
        &positional[3],
    );
    let (kind, default_mode, whiteout) = match kind_text.as_str() {
        "fifo" => (SpecialKind::Fifo, 0o644, false),
        "socket" => (SpecialKind::Socket, 0o644, false),
        "character" | "char" => (SpecialKind::CharacterDevice, 0o644, false),
        "block" => (SpecialKind::BlockDevice, 0o644, false),
        "whiteout" => (SpecialKind::CharacterDevice, 0, true),
        other => {
            return Err(usage(format!(
                "kind {other:?} is not fifo, socket, character, block or whiteout"
            )))
        }
    };
    let major = major.unwrap_or(0);
    let minor = minor.unwrap_or(0);
    if whiteout && (major != 0 || minor != 0) {
        return Err(usage("a whiteout is a character device 0:0".to_string()));
    }
    if !kind.has_device() && (major != 0 || minor != 0) {
        return Err(usage(format!("a {} carries no device number", kind.name())));
    }
    let fs = Filesystem::mount_rw(image).map_err(|e| format!("mount {image}: {e}"))?;
    let rec = fs
        .create_special(
            parent,
            basename,
            kind,
            major,
            minor,
            mode.unwrap_or(default_mode),
        )
        .map_err(|e| format!("create {parent}/{basename}: {e}"))?;
    let trimmed = parent.trim_end_matches('/');
    println!("created {} {trimmed}/{basename} rec={rec}", kind.name());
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

fn parse_octal(text: &str) -> Option<u32> {
    let digits = text
        .strip_prefix("0o")
        .or_else(|| text.strip_prefix("0O"))
        .unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return None;
    }
    u32::from_str_radix(digits, 8).ok()
}

fn parse_u32(text: &str) -> Option<u32> {
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}
