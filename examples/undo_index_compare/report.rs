use std::ops::Range;

/// The node header, and the first entry's offset is from it.
const NODE: usize = 0x18;
/// An index entry's own header; its key follows.
const ENTRY_HEADER: usize = 0x10;
/// A `$FILE_NAME` key up to its name.
const FILE_NAME_HEADER: usize = 0x42;
const FLAG_LAST: u64 = 2;

/// What to print about two normalised copies of the index block at `at`, or
/// `None` when they are the same. Any byte that differs is a difference: the
/// fields only name it, a time as well as anything else (#1672).
pub(super) fn block_report(at: u64, ours: &[u8], restart: &[u8]) -> Option<Vec<String>> {
    if ours == restart {
        return None;
    }
    let mut lines = vec![format!(
        "index block at {at:#x} ({} bytes) differs",
        ours.len()
    )];
    let named = lines.len();
    field_lines(ours, restart, &mut lines);
    if lines.len() == named {
        lines.push("    no named field holds the bytes that differ".to_string());
    }
    // The bytes themselves, whatever the fields made of them.
    lines.extend(
        ours.iter()
            .zip(restart)
            .enumerate()
            .filter(|(_, (a, b))| a != b)
            .take(16)
            .map(|(i, (a, b))| format!("    byte {i:#x}: replay {a:#04x}, restart {b:#04x}")),
    );
    entry_lines("  uninterrupted replay", ours, &mut lines);
    entry_lines("  Windows' restart", restart, &mut lines);
    Some(lines)
}

fn entry_lines(side: &str, block: &[u8], lines: &mut Vec<String>) {
    let mut entries = Vec::new();
    match fs_ntfs::index_io::collect_indx_block_entries(block, &mut entries) {
        Ok(()) => {
            lines.push(format!("{side}: {} entries", entries.len()));
            for e in &entries {
                lines.push(format!(
                    "    record {} seq {}: {}",
                    e.file_record_number, e.sequence, e.name
                ));
            }
        }
        Err(e) => lines.push(format!("{side}: entries unreadable: {e}")),
    }
}

/// How a field's bytes are printed.
#[derive(Clone, Copy)]
enum Shown {
    Reference,
    Time,
    Number,
    Hex,
    Name,
    Bytes,
}

type Field = (&'static str, Range<usize>, Shown);

/// The fields of the block ahead of its first entry.
/// <https://flatcap.github.io/linux-ntfs/ntfs/concepts/index_record.html>
/// <https://flatcap.github.io/linux-ntfs/ntfs/concepts/node_header.html>
const BLOCK_FIELDS: [Field; 9] = [
    ("magic", 0x00..0x04, Shown::Bytes),
    ("update sequence offset", 0x04..0x06, Shown::Hex),
    ("update sequence count", 0x06..0x08, Shown::Number),
    ("LSN", 0x08..0x10, Shown::Hex),
    ("block VCN", 0x10..0x18, Shown::Number),
    ("first entry offset", 0x18..0x1c, Shown::Hex),
    ("size of entries", 0x1c..0x20, Shown::Hex),
    ("allocated size", 0x20..0x24, Shown::Hex),
    ("node flags", 0x24..0x28, Shown::Hex),
];

const ENTRY_FIELDS: [Field; 5] = [
    ("file reference", 0x00..0x08, Shown::Reference),
    ("entry length", 0x08..0x0a, Shown::Number),
    ("key length", 0x0a..0x0c, Shown::Number),
    ("entry flags", 0x0c..0x0e, Shown::Hex),
    ("entry padding", 0x0e..0x10, Shown::Bytes),
];

/// <https://flatcap.github.io/linux-ntfs/ntfs/attributes/file_name.html>
const FILE_NAME_FIELDS: [Field; 11] = [
    ("parent reference", 0x00..0x08, Shown::Reference),
    ("creation time", 0x08..0x10, Shown::Time),
    ("modification time", 0x10..0x18, Shown::Time),
    ("MFT change time", 0x18..0x20, Shown::Time),
    ("last access time", 0x20..0x28, Shown::Time),
    ("allocated size", 0x28..0x30, Shown::Number),
    ("real size", 0x30..0x38, Shown::Number),
    ("file attributes", 0x38..0x3c, Shown::Hex),
    ("EA size or reparse tag", 0x3c..0x40, Shown::Hex),
    ("name length", 0x40..0x41, Shown::Number),
    ("namespace", 0x41..0x42, Shown::Number),
];

/// The little-endian number in up to eight bytes.
fn number(bytes: &[u8]) -> u64 {
    bytes.iter().rev().fold(0, |n, &b| n << 8 | u64::from(b))
}

/// One index entry, from its header to the end its length gives.
#[derive(Clone, Copy)]
struct Entry<'a> {
    at: usize,
    bytes: &'a [u8],
}

impl<'a> Entry<'a> {
    fn reference(&self) -> &'a [u8] {
        &self.bytes[..8]
    }

    fn is_end(&self) -> bool {
        number(&self.bytes[0x0c..0x0e]) & FLAG_LAST != 0
    }

    /// The key; `entries` checked that it fits the entry.
    fn key(&self) -> &'a [u8] {
        &self.bytes[ENTRY_HEADER..][..number(&self.bytes[0x0a..0x0c]) as usize]
    }

    /// The UTF-16 name, when the key is a whole `$FILE_NAME`.
    fn name(&self) -> Option<&'a [u8]> {
        let key = self.key();
        let name = key.get(FILE_NAME_HEADER..)?;
        (name.len() == usize::from(key[0x40]) * 2).then_some(name)
    }

    /// Whether both hold the same key: the same name, whatever the rest of a
    /// `$FILE_NAME` says, or the same bytes for any other key.
    fn same_key(&self, other: &Entry) -> bool {
        if self.is_end() || other.is_end() {
            return self.is_end() && other.is_end();
        }
        match (self.name(), other.name()) {
            (Some(a), Some(b)) => a == b,
            (None, None) => self.key() == other.key(),
            _ => false,
        }
    }

    fn count_in(&self, entries: &[Entry]) -> usize {
        entries.iter().filter(|e| self.same_key(e)).count()
    }

    fn label(&self) -> String {
        if self.is_end() {
            return format!("    entry at {:#x} (the end entry)", self.at);
        }
        let name = self
            .name()
            .map_or("not a $FILE_NAME".to_string(), |n| show(n, Shown::Name));
        let reference = show(self.reference(), Shown::Reference);
        format!("    entry at {:#x} ({reference}, {name})", self.at)
    }
}

/// The entries of a block, its end entry included, and where they stop;
/// `None` when they cannot be walked.
fn entries(block: &[u8]) -> Option<(Vec<Entry<'_>>, usize)> {
    let first = number(block.get(0x18..0x1c)?) as usize;
    let end = NODE + number(block.get(0x1c..0x20)?) as usize;
    let node = block.get(..end)?;
    let mut at = NODE + first;
    let mut found = Vec::new();
    loop {
        let header = node.get(at..)?.get(..ENTRY_HEADER)?;
        let length = number(&header[0x08..0x0a]) as usize;
        let key = number(&header[0x0a..0x0c]) as usize;
        if length < ENTRY_HEADER + key {
            return None;
        }
        let entry = Entry {
            at,
            bytes: node[at..].get(..length)?,
        };
        found.push(entry);
        at += length;
        if entry.is_end() {
            return Some((found, at));
        }
    }
}

fn field_lines(ours: &[u8], restart: &[u8], lines: &mut Vec<String>) {
    let (Some((a, a_end)), Some((b, b_end))) = (entries(ours), entries(restart)) else {
        lines.push("    the entries of one side cannot be walked: only bytes follow".to_string());
        return;
    };
    let block = "    block header";
    for field in &BLOCK_FIELDS {
        field_line(block, field, ours, restart, lines);
    }
    let before = |entries: &[Entry]| 0x28..entries[0].at.max(0x28);
    slice_line(
        block,
        "update sequence array and padding",
        &ours[before(&a)],
        &restart[before(&b)],
        Shown::Bytes,
        lines,
    );

    let unpaired = |e: &Entry, side: &str, mine: &[Entry], other: &[Entry]| {
        let how = if e.count_in(mine) > e.count_in(other) {
            "only in"
        } else {
            "in another order in"
        };
        format!("{}: {how} {side}", e.label())
    };
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        let x_later = a.get(i).is_some_and(|x| x.count_in(&b[j..]) > 0);
        let y_later = b.get(j).is_some_and(|y| y.count_in(&a[i..]) > 0);
        if let (Some(x), Some(y)) = (a.get(i), b.get(j)) {
            // A key held by one side only is a rename when the file is the
            // same.
            let renamed = !x_later && !y_later && !x.is_end() && x.reference() == y.reference();
            if x.same_key(y) || renamed {
                compare_entries(x, y, lines);
                i += 1;
                j += 1;
                continue;
            }
        }
        // The side whose entry the other does not hold further on moves; both
        // do when neither or each is held.
        if let Some(x) = a.get(i).filter(|_| !x_later || y_later) {
            lines.push(unpaired(x, "the replay", &a, &b));
            i += 1;
        }
        if let Some(y) = b.get(j).filter(|_| !y_later || x_later) {
            lines.push(unpaired(y, "Windows' restart", &b, &a));
            j += 1;
        }
    }
    // Entries that end in different places leave slack that cannot be the
    // same bytes; the sizes and the entries above already say so.
    if a_end == b_end {
        slice_line(
            "    after the entries",
            "slack",
            &ours[a_end..],
            &restart[b_end..],
            Shown::Bytes,
            lines,
        );
    }
}

fn compare_entries(ours: &Entry, restart: &Entry, lines: &mut Vec<String>) {
    let label = ours.label();
    for field in &ENTRY_FIELDS {
        field_line(&label, field, ours.bytes, restart.bytes, lines);
    }
    let (a, b) = (ours.key(), restart.key());
    if let (Some(a_name), Some(b_name)) = (ours.name(), restart.name()) {
        for field in &FILE_NAME_FIELDS {
            field_line(&label, field, a, b, lines);
        }
        slice_line(&label, "name", a_name, b_name, Shown::Name, lines);
    } else {
        slice_line(&label, "key", a, b, Shown::Bytes, lines);
    }
    slice_line(
        &label,
        "padding and child VCN",
        &ours.bytes[ENTRY_HEADER + a.len()..],
        &restart.bytes[ENTRY_HEADER + b.len()..],
        Shown::Bytes,
        lines,
    );
}

fn field_line(place: &str, field: &Field, ours: &[u8], restart: &[u8], lines: &mut Vec<String>) {
    let (what, range, shown) = field;
    let (a, b) = (&ours[range.clone()], &restart[range.clone()]);
    slice_line(place, what, a, b, *shown, lines);
}

fn slice_line(
    place: &str,
    what: &str,
    ours: &[u8],
    restart: &[u8],
    shown: Shown,
    lines: &mut Vec<String>,
) {
    if ours != restart {
        lines.push(format!(
            "{place}: {what}: replay {}, restart {}",
            show(ours, shown),
            show(restart, shown)
        ));
    }
}

fn show(bytes: &[u8], shown: Shown) -> String {
    let n = || number(bytes);
    match shown {
        Shown::Reference => format!("record {} seq {}", n() & 0xffff_ffff_ffff, n() >> 48),
        Shown::Time => filetime(n()),
        Shown::Number => n().to_string(),
        Shown::Hex => format!("{:#x}", n()),
        Shown::Name => char::decode_utf16(bytes.chunks(2).map(|c| number(c) as u16))
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect(),
        Shown::Bytes => {
            let more = if bytes.len() > 16 { "..." } else { "" };
            let hex: String = bytes.iter().take(16).map(|b| format!("{b:02x}")).collect();
            format!("{} bytes {hex}{more}", bytes.len())
        }
    }
}

/// A FILETIME, 100 ns units since 1601-01-01 UTC, to its last digit.
fn filetime(units: u64) -> String {
    let (seconds, fraction) = (units / 10_000_000, units % 10_000_000);
    let (mut days, second) = (seconds / 86_400, seconds % 86_400);
    let mut year = 1601;
    let leap = |y: u64| y.is_multiple_of(4) && (!y.is_multiple_of(100) || y.is_multiple_of(400));
    // 400 years are always 146097 days.
    year += days / 146_097 * 400;
    days %= 146_097;
    while days >= 365 + u64::from(leap(year)) {
        days -= 365 + u64::from(leap(year));
        year += 1;
    }
    let february = 28 + u64::from(leap(year));
    let mut month = 1;
    for length in [31, february, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31] {
        if days < length {
            break;
        }
        days -= length;
        month += 1;
    }
    format!(
        "{year:04}-{month:02}-{:02}T{:02}:{:02}:{:02}.{fraction:07}Z",
        days + 1,
        second / 3600,
        second / 60 % 60,
        second % 60
    )
}
