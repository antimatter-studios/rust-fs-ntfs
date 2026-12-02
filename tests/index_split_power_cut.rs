//! A power cut in the middle of a directory's index-leaf split must not hide
//! names that were committed before it.
//!
//! The split writes the new right leaf, then shrinks the old left leaf, and only
//! then publishes the routing (the parent). A cut between the last two leaves the
//! parent still routing to a leaf that has lost the upper half of its names.
//!
//! The device is an in-memory image that stops taking writes at a chosen write
//! (every later write is lost, as after a power cut). Every create that can split
//! is cut at every one of its writes; the volume is then read back with the
//! upstream `ntfs` crate, walking the directory's index from its root, and every
//! name made before the interrupted create must be listed.

use fs_ntfs::block_io::BlockIo;
use fs_ntfs::mkfs::format_filesystem;
use fs_ntfs::write;
use ntfs::indexes::NtfsFileNameIndex;
use ntfs::structured_values::NtfsFileNamespace;
use ntfs::Ntfs;
use std::io::Cursor;

const SIZE: u64 = 8 * 1024 * 1024;
const CLUSTER: u32 = 4096;
const RECORD: u32 = 1024;
/// Long names, so a 4 KiB leaf holds few and splits early.
const NAME_PAD: usize = 180;
/// More than enough creates to promote the root and split a leaf twice.
const CREATES: usize = 40;

#[derive(Clone)]
struct CutMem {
    bytes: Vec<u8>,
    writes: usize,
    /// The write (1-based) from which nothing lands, and which fails.
    cut_from: usize,
}

impl CutMem {
    fn whole(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            writes: 0,
            cut_from: usize::MAX,
        }
    }
}

impl BlockIo for CutMem {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        let o = offset as usize;
        buf.copy_from_slice(
            self.bytes
                .get(o..o + buf.len())
                .ok_or("read past the end")?,
        );
        Ok(())
    }
    fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), String> {
        self.writes += 1;
        if self.writes >= self.cut_from {
            return Err(format!("power cut at write #{}", self.writes));
        }
        let o = offset as usize;
        self.bytes
            .get_mut(o..o + buf.len())
            .ok_or("write past the end")?
            .copy_from_slice(buf);
        Ok(())
    }
    fn size(&self) -> u64 {
        self.bytes.len() as u64
    }
    fn sync(&mut self) -> Result<(), String> {
        if self.writes >= self.cut_from {
            return Err("power cut".into());
        }
        Ok(())
    }
}

fn name(i: usize) -> String {
    format!("f{i:04}{}.txt", "x".repeat(NAME_PAD))
}

/// Every name the directory's index lists when walked from its root.
fn listed(bytes: &[u8], dir: &str) -> Vec<String> {
    let mut reader = Cursor::new(bytes);
    let mut ntfs = Ntfs::new(&mut reader).expect("ntfs");
    ntfs.read_upcase_table(&mut reader).expect("upcase");
    let root = ntfs.root_directory(&mut reader).expect("root");
    let idx = root.directory_index(&mut reader).expect("root index");
    let mut finder = idx.finder();
    let entry = NtfsFileNameIndex::find(&mut finder, &ntfs, &mut reader, dir)
        .expect("dir present")
        .expect("dir find");
    let file = entry.to_file(&ntfs, &mut reader).expect("file");
    let index = file.directory_index(&mut reader).expect("dir index");
    let mut entries = index.entries();
    let mut names = Vec::new();
    while let Some(e) = entries.next(&mut reader) {
        let Ok(e) = e else { break };
        let key = e.key().expect("key").expect("key ok");
        if key.namespace() != NtfsFileNamespace::Dos {
            names.push(key.name().to_string_lossy());
        }
    }
    names
}

fn fresh() -> CutMem {
    fresh_with_dir().0
}

fn fresh_with_dir() -> (CutMem, u64) {
    let mut io = CutMem::whole(vec![0u8; SIZE as usize]);
    format_filesystem(&mut io, SIZE, CLUSTER, RECORD, Some("CUT"), Some(0xC07)).expect("format");
    let dir = write::mkdir_io(&mut io, "/", "d").expect("mkdir");
    (io, dir)
}

#[test]
fn a_power_cut_in_a_leaf_split_never_hides_a_committed_name() {
    let mut base = fresh();
    let mut committed: Vec<String> = Vec::new();
    let mut cuts = 0usize;
    let mut losses: Vec<String> = Vec::new();

    for i in 0..CREATES {
        let n = name(i);
        // The writes this create makes when nothing is cut.
        let mut whole = base.clone();
        whole.writes = 0;
        write::create_file_io(&mut whole, "/d", &n).expect("create");
        let total = whole.writes;

        for cut in 1..=total {
            let mut crashed = base.clone();
            crashed.writes = 0;
            crashed.cut_from = cut;
            let _ = write::create_file_io(&mut crashed, "/d", &n);
            cuts += 1;
            let seen = listed(&crashed.bytes, "d");
            for earlier in &committed {
                if !seen.contains(earlier) {
                    losses.push(format!(
                        "create #{i}, cut at write {cut} of {total}: lost {}",
                        &earlier[..5]
                    ));
                    break;
                }
            }
        }
        base = whole;
        base.writes = 0;
        committed.push(n);
    }
    assert!(cuts > CREATES, "the sweep made {cuts} cuts");
    assert!(
        losses.is_empty(),
        "committed names were hidden by a cut ({} of {cuts} cuts):\n{}",
        losses.len(),
        losses.join("\n")
    );
}

/// The names our own reader lists for the directory.
fn our_listing(io: &mut CutMem, dir: u64) -> Vec<String> {
    fs_ntfs::read::read_dir_entries(io, dir)
        .expect("our listing")
        .into_iter()
        .map(|e| e.name)
        .collect()
}

fn duplicates(names: &[String]) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    names
        .iter()
        .filter(|n| !seen.insert((*n).clone()))
        .map(|n| n[..5].to_string())
        .collect()
}

/// What a cut that left names in two places looks like to the driver: each
/// state a cut leaves is listed, then written to by the driver (remove, create,
/// rename, a further split) and checked by fsck. A name must never be listed
/// twice, survive its removal, or be lost.
#[test]
fn what_a_cut_split_below_the_root_leaves_behind_is_listed_once_and_removed_for_good() {
    cut_states_are_clean(16);
}

/// The same, once the tree is three levels deep. A split below a non-root
/// block publishes in that block, a separate write from the one that frees the
/// replaced blocks; between the two the replaced blocks are allocated but no
/// longer reached, and our reader and remover follow the tree, so they are not
/// seen.
#[test]
fn what_a_cut_split_in_a_three_level_tree_leaves_behind_is_listed_once() {
    let orphans = cut_states_are_clean(CREATES);
    // Salvage reads every allocated block, so it still shows the replaced
    // blocks' names that the tree no longer reaches.
    assert!(
        orphans > 0,
        "no cut left a replaced block for salvage to read"
    );
}

fn cut_states_are_clean(creates: usize) -> usize {
    let mut orphans = 0usize;
    let (mut base, dir) = fresh_with_dir();
    let mut committed: Vec<String> = Vec::new();
    let mut states = 0usize;
    let mut findings: Vec<String> = Vec::new();
    let mut note = |what: String| {
        if !findings.contains(&what) {
            findings.push(what);
        }
    };

    for i in 0..creates {
        let n = name(i);
        let mut whole = base.clone();
        whole.writes = 0;
        write::create_file_io(&mut whole, "/d", &n).expect("create");
        let total = whole.writes;

        for cut in 1..=total {
            let mut crashed = base.clone();
            crashed.writes = 0;
            crashed.cut_from = cut;
            let _ = write::create_file_io(&mut crashed, "/d", &n);
            crashed.cut_from = usize::MAX;
            crashed.writes = 0;
            let tag = format!("create #{i} cut {cut}/{total}");
            states += 1;

            // Listings: the upstream parser's and ours.
            let up = listed(&crashed.bytes, "d");
            let ours = our_listing(&mut crashed, dir);
            if !duplicates(&up).is_empty() {
                note(format!("{tag}: upstream lists {:?} twice", duplicates(&up)));
            }
            let every = fs_ntfs::read::read_dir_entries_every_block(&mut crashed, dir)
                .expect("salvage listing")
                .len();
            if every > ours.len() {
                orphans += 1;
            }
            if !duplicates(&ours).is_empty() {
                note(format!(
                    "{tag}: our listing has {:?} twice",
                    duplicates(&ours)
                ));
            }

            // The driver removes every committed name, one by one.
            let mut after_remove = crashed.clone();
            for (k, gone) in committed.iter().enumerate() {
                if let Err(e) = write::unlink_io(&mut after_remove, &format!("/d/{gone}")) {
                    note(format!("{tag}: unlink {} failed: {e}", &gone[..5]));
                    break;
                }
                let now = listed(&after_remove.bytes, "d");
                if now.contains(gone) {
                    note(format!(
                        "{tag}: {} is still listed after its removal",
                        &gone[..5]
                    ));
                }
                let kept = committed[k + 1..].iter().all(|c| now.contains(c));
                if !kept {
                    note(format!("{tag}: removing {} lost another name", &gone[..5]));
                }
            }
            if !duplicates(&listed(&after_remove.bytes, "d")).is_empty() {
                note(format!("{tag}: a name is listed twice after the removals"));
            }

            // Names are added until the directory splits again.
            let mut grown = crashed.clone();
            let mut all = committed.clone();
            let mut grow_ok = true;
            for j in 100..130 {
                let extra = name(j);
                if let Err(e) = write::create_file_io(&mut grown, "/d", &extra) {
                    note(format!("{tag}: a later create failed: {e}"));
                    grow_ok = false;
                    break;
                }
                all.push(extra);
            }
            if grow_ok {
                let now = listed(&grown.bytes, "d");
                if let Some(lost) = all.iter().find(|c| !now.contains(c)) {
                    note(format!(
                        "{tag}: after more creates {} is missing",
                        &lost[..5]
                    ));
                }
                if !duplicates(&now).is_empty() {
                    note(format!(
                        "{tag}: after more creates {:?} is listed twice",
                        duplicates(&now)
                    ));
                }
            }

            // A rename of the committed name that sorts last.
            if let Some(last) = committed.iter().max() {
                let mut renamed = crashed.clone();
                let to = format!("g{}", &last[1..]);
                match write::rename_io(&mut renamed, &format!("/d/{last}"), &to) {
                    Err(e) => note(format!("{tag}: rename failed: {e}")),
                    Ok(()) => {
                        let now = listed(&renamed.bytes, "d");
                        if now.contains(last) || !now.contains(&to) {
                            note(format!(
                                "{tag}: after the rename the old name is {} and the new one {}",
                                if now.contains(last) {
                                    "still listed"
                                } else {
                                    "gone"
                                },
                                if now.contains(&to) {
                                    "listed"
                                } else {
                                    "missing"
                                }
                            ));
                        }
                    }
                }
            }

            // fsck, then the listing again.
            let mut checked = crashed.clone();
            match fs_ntfs::fsck::fsck_io(&mut checked, None) {
                Err(e) => note(format!("{tag}: fsck refused: {e}")),
                Ok(_) => {
                    let now = listed(&checked.bytes, "d");
                    if !duplicates(&now).is_empty() {
                        note(format!(
                            "{tag}: after fsck {:?} is still listed twice",
                            duplicates(&now)
                        ));
                    }
                }
            }
        }
        base = whole;
        base.writes = 0;
        committed.push(n);
    }
    eprintln!("{states} cut states probed");
    assert!(
        findings.is_empty(),
        "{} findings:\n{}",
        findings.len(),
        findings.join("\n")
    );
    orphans
}

/// A device with a volatile write cache. A write is visible to reads at once and
/// is durable only once `sync` returns. At a power cut each write since the last
/// flush is kept or lost on its own, and the kept ones land in any order.
#[derive(Clone)]
struct VolatileMem {
    live: Vec<u8>,
    durable: Vec<u8>,
    pending: Vec<(usize, Vec<u8>)>,
    writes: usize,
    accept: usize,
}

impl VolatileMem {
    fn flushed(bytes: Vec<u8>) -> Self {
        Self {
            durable: bytes.clone(),
            live: bytes,
            pending: Vec::new(),
            writes: 0,
            accept: usize::MAX,
        }
    }

    fn flush(&mut self) {
        for (at, data) in self.pending.drain(..) {
            self.durable[at..at + data.len()].copy_from_slice(&data);
        }
    }

    /// What the disk holds after the power goes, for `seed`.
    fn after_power_cut(&self, seed: u64) -> Vec<u8> {
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut kept: Vec<&(usize, Vec<u8>)> = self
            .pending
            .iter()
            .filter(|_| (next() >> 33) & 1 == 0)
            .collect();
        for i in (1..kept.len()).rev() {
            kept.swap(i, ((next() >> 20) % (i as u64 + 1)) as usize);
        }
        let mut image = self.durable.clone();
        for (at, data) in kept {
            image[*at..*at + data.len()].copy_from_slice(data);
        }
        image
    }
}

impl BlockIo for VolatileMem {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        let o = offset as usize;
        buf.copy_from_slice(self.live.get(o..o + buf.len()).ok_or("read past the end")?);
        Ok(())
    }
    fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), String> {
        self.writes += 1;
        if self.writes > self.accept {
            return Err(format!("power cut after write #{}", self.accept));
        }
        let o = offset as usize;
        self.live
            .get_mut(o..o + buf.len())
            .ok_or("write past the end")?
            .copy_from_slice(buf);
        self.pending.push((o, buf.to_vec()));
        Ok(())
    }
    fn size(&self) -> u64 {
        self.live.len() as u64
    }
    fn sync(&mut self) -> Result<(), String> {
        if self.writes >= self.accept {
            return Err("power cut".into());
        }
        self.flush();
        Ok(())
    }
}

const SEEDS: u64 = 6;

fn volatile_sweep(creates: usize) -> usize {
    let (plain, dir) = fresh_with_dir();
    let mut base = VolatileMem::flushed(plain.bytes);
    let mut committed: Vec<String> = Vec::new();
    let mut losses: Vec<String> = Vec::new();
    let mut crashes = 0usize;
    for i in 0..creates {
        let n = name(i);
        let mut whole = base.clone();
        write::create_file_io(&mut whole, "/d", &n).expect("create");
        let total = whole.writes;
        // The power goes just after write `cut` reached the cache, before
        // whatever flush follows it.
        for cut in 0..total {
            for seed in 0..SEEDS {
                let mut crashed = base.clone();
                crashed.writes = 0;
                crashed.accept = cut;
                let _ = write::create_file_io(&mut crashed, "/d", &n);
                let image = crashed.after_power_cut(seed * 1000 + cut as u64);
                crashes += 1;
                let seen = listed(&image, "d");
                // Our own reader honours the allocation bitmap, as the next
                // insert does when it reuses a freed block: both must agree
                // with the tree, and a block freed must no longer be routed to.
                let mut reopened = VolatileMem::flushed(image.clone());
                let ours = fs_ntfs::read::read_dir_entries(&mut reopened, dir)
                    .expect("our listing")
                    .into_iter()
                    .map(|e| e.name)
                    .collect::<Vec<_>>();
                if let Some(lost) = committed.iter().find(|c| !ours.contains(c)) {
                    losses.push(format!(
                        "create #{i}, cut {cut}/{total}, seed {seed}: our reader lost {}",
                        &lost[..5]
                    ));
                    continue;
                }
                if !duplicates(&ours).is_empty() {
                    losses.push(format!(
                        "create #{i}, cut {cut}/{total}, seed {seed}: our reader lists {:?} twice",
                        duplicates(&ours)
                    ));
                    continue;
                }
                // A later insert reuses freed blocks: it must not overwrite
                // one the tree still reaches.
                let mut next = reopened.clone();
                if write::create_file_io(&mut next, "/d", &name(900 + i)).is_ok() {
                    let after = listed(&next.live, "d");
                    if let Some(lost) = committed.iter().find(|c| !after.contains(c)) {
                        losses.push(format!(
                            "create #{i}, cut {cut}/{total}, seed {seed}: the next create lost {}",
                            &lost[..5]
                        ));
                        continue;
                    }
                }
                if let Some(lost) = committed.iter().find(|c| !seen.contains(c)) {
                    losses.push(format!(
                        "create #{i}, cut {cut}/{total}, seed {seed}: lost {}",
                        &lost[..5]
                    ));
                } else if !duplicates(&seen).is_empty() {
                    losses.push(format!(
                        "create #{i}, cut {cut}/{total}, seed {seed}: {:?} listed twice",
                        duplicates(&seen)
                    ));
                }
            }
        }
        whole.flush();
        whole.writes = 0;
        base = whole;
        committed.push(n);
    }
    assert!(
        losses.is_empty(),
        "{} of {crashes} cache losses hid or doubled a name:\n{}",
        losses.len(),
        losses.join("\n")
    );
    crashes
}

#[test]
fn a_cache_that_loses_or_reorders_unflushed_writes_never_hides_a_name_below_the_root() {
    assert!(volatile_sweep(16) > 100);
}

#[test]
fn a_cache_that_loses_or_reorders_unflushed_writes_never_hides_a_name_in_a_three_level_tree() {
    assert!(volatile_sweep(CREATES) > 1000);
}

// ---- a directory whose index attributes live in an extension record -------
//
// Windows moves attributes into extension records when a directory's base
// record is full, and then `$INDEX_ALLOCATION:$I30` and `$BITMAP:$I30` may be in one.
// This crate only moves EAs and named streams there, so the shape is built by
// hand: a directory with an 700-byte EA (so it has an `$ATTRIBUTE_LIST` and an
// extension record; 800 bytes leave the extension no room for the index attributes) whose two index attributes are then moved into that record.

fn u16_at(b: &[u8], at: usize) -> usize {
    usize::from(u16::from_le_bytes([b[at], b[at + 1]]))
}
fn u32_at(b: &[u8], at: usize) -> usize {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap()) as usize
}

/// Move `$INDEX_ALLOCATION:$I30` and `$BITMAP:$I30` out of directory `dir`'s base
/// record into its extension record, and make the `$ATTRIBUTE_LIST` say so.
fn move_index_attributes_to_the_extension(io: &mut CutMem, dir: u64) {
    use fs_ntfs::attr_io::{self, AttrType};
    use fs_ntfs::mft_io;
    // The extension record: the one the list names for the EA.
    let list = fs_ntfs::read::read_attribute_value(io, dir, AttrType::AttributeList, None)
        .expect("attribute list");
    let entries = fs_ntfs::read::parse_attribute_list(&list).expect("entries");
    let ext = entries
        .iter()
        .map(|e| e.record_number)
        .find(|&n| n != dir)
        .expect("an extension record");
    let mut taken: Vec<(u32, Vec<u8>)> = Vec::new();
    mft_io::update_mft_record_io(io, dir, |rec| {
        // Bitmap (0xB0) first: it is after the allocation (0xA0), so the offset of the
        // other stays put.
        for ty in [0xB0u32, 0xA0] {
            let loc = attr_io::iter_attributes(rec)
                .find(|a| a.type_code == ty && a.name_length == 4)
                .expect("the index attribute is in the base");
            let (at, len) = (loc.attr_offset, loc.attr_length);
            taken.push((ty, rec[at..at + len].to_vec()));
            let used = u32_at(rec, 0x18);
            rec.copy_within(at + len..used, at);
            rec[used - len..used].fill(0);
            rec[0x18..0x1C].copy_from_slice(&((used - len) as u32).to_le_bytes());
        }
        Ok(())
    })
    .expect("take the attributes out of the base record");
    taken.reverse(); // 0xA0 then 0xB0: type order
    let mut ids = Vec::new();
    mft_io::update_mft_record_io(io, ext, |rec| {
        let first_after = attr_io::iter_attributes(rec)
            .find(|a| a.type_code > 0xA0)
            .expect("the extension holds a later attribute")
            .attr_offset;
        let used = u32_at(rec, 0x18);
        let total: usize = taken.iter().map(|(_, b)| b.len()).sum();
        assert!(used + total <= u32_at(rec, 0x1C), "the extension has room");
        rec.copy_within(first_after..used, first_after + total);
        let mut at = first_after;
        for (n, (_, bytes)) in taken.iter().enumerate() {
            rec[at..at + bytes.len()].copy_from_slice(bytes);
            let id = 0x70 + n as u16;
            rec[at + 0xE..at + 0x10].copy_from_slice(&id.to_le_bytes());
            ids.push(id);
            at += bytes.len();
        }
        rec[0x18..0x1C].copy_from_slice(&((used + total) as u32).to_le_bytes());
        Ok(())
    })
    .expect("put the attributes in the extension record");
    let (_, ext_rec) = mft_io::read_mft_record_io(io, ext).expect("extension");
    let sequence = u64::from(u16::from_le_bytes([ext_rec[0x10], ext_rec[0x11]]));
    mft_io::update_mft_record_io(io, dir, |rec| {
        let list = attr_io::find_attribute(rec, AttrType::AttributeList, None).expect("list");
        let value = list.attr_offset + list.resident_value_offset.expect("resident") as usize;
        let end = value + list.resident_value_length.expect("resident") as usize;
        let mut at = value;
        while at < end {
            let (ty, len) = (u32_at(rec, at) as u32, u16_at(rec, at + 4));
            if let Some(n) = taken.iter().position(|(t, _)| *t == ty) {
                let reference = ext | (sequence << 48);
                rec[at + 0x10..at + 0x18].copy_from_slice(&reference.to_le_bytes());
                rec[at + 0x18..at + 0x1A].copy_from_slice(&ids[n].to_le_bytes());
            }
            at += len;
        }
        Ok(())
    })
    .expect("repoint the attribute list");
}

fn fresh_with_index_in_extension() -> (CutMem, u64) {
    let (mut io, dir) = fresh_with_dir();
    // An attribute too big for the base record next to the index: 800 bytes puts it
    // in an extension record that then has no room for the index attributes, so the
    // first size that leaves 200 bytes is used.
    let attribute = std::env::var("EA_BYTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(700usize);
    write::write_ea_io(&mut io, "/d", b"USER.BIG", &vec![7u8; attribute], 0)
        .expect("a big attribute");
    for i in 0..2 {
        write::create_file_io(&mut io, "/d", &name(i)).expect("create");
    }
    move_index_attributes_to_the_extension(&mut io, dir);
    // The shape holds: a reader finds both names through the moved attributes.
    assert_eq!(listed(&io.bytes, "d").len(), 2, "the volume still reads");
    (io, dir)
}

/// Every create after the first two is cut at every write; the volume read back by
/// the upstream parser and by our own reader must list every earlier name, and a
/// further create must not overwrite a block the tree still reaches (it takes any
/// block the bitmap calls free).
fn extension_sweep(creates: usize) -> usize {
    let (mut base, dir) = fresh_with_index_in_extension();
    let mut committed: Vec<String> = (0..2).map(name).collect();
    let mut cuts = 0usize;
    let mut problems: Vec<String> = Vec::new();
    for i in 2..creates {
        let n = name(i);
        let mut whole = base.clone();
        whole.writes = 0;
        write::create_file_io(&mut whole, "/d", &n).expect("create");
        let total = whole.writes;
        for cut in 1..=total {
            let mut crashed = base.clone();
            crashed.writes = 0;
            crashed.cut_from = cut;
            let _ = write::create_file_io(&mut crashed, "/d", &n);
            crashed.cut_from = usize::MAX;
            crashed.writes = 0;
            cuts += 1;
            let tag = format!("create #{i}, cut {cut}/{total}");
            match fs_ntfs::read::read_dir_entries(&mut crashed, dir) {
                Err(e) => problems.push(format!("{tag}: our reader refuses the directory: {e}")),
                Ok(entries) => {
                    let ours: Vec<String> = entries.into_iter().map(|e| e.name).collect();
                    if let Some(lost) = committed.iter().find(|c| !ours.contains(c)) {
                        problems.push(format!("{tag}: our reader lost {}", &lost[..5]));
                    }
                }
            }
            let seen = listed(&crashed.bytes, "d");
            if let Some(lost) = committed.iter().find(|c| !seen.contains(c)) {
                problems.push(format!("{tag}: the upstream parser lost {}", &lost[..5]));
            }
            // What a later writer does with a block the bitmap calls free.
            let mut later = crashed.clone();
            let mut all = committed.clone();
            for j in 100..112 {
                if write::create_file_io(&mut later, "/d", &name(j)).is_err() {
                    problems.push(format!("{tag}: a later create failed"));
                    break;
                }
                all.push(name(j));
            }
            let after = listed(&later.bytes, "d");
            if let Some(lost) = all.iter().find(|c| !after.contains(c)) {
                problems.push(format!("{tag}: after later creates {} is gone", &lost[..5]));
            }
        }
        base = whole;
        base.writes = 0;
        committed.push(n);
    }
    assert!(
        problems.is_empty(),
        "{} problems in {cuts} cuts (index attributes in an extension record):\n{}",
        problems.len(),
        problems.join("\n")
    );
    cuts
}

#[test]
fn a_cut_split_of_a_directory_with_an_attribute_list_frees_no_live_block() {
    assert!(extension_sweep(24) > 100);
}

/// rmdir reads every allocated block, not the tree's: a directory whose names were
/// all removed is refused while a block a cut left allocated and unreachable still
/// holds names, and removed when no allocated block does.
#[test]
fn rmdir_reads_every_allocated_block() {
    let (mut base, dir) = fresh_with_dir();
    let mut committed: Vec<String> = Vec::new();
    let (mut refused, mut removed) = (0usize, 0usize);
    for i in 0..CREATES.min(24) {
        let n = name(i);
        let mut whole = base.clone();
        whole.writes = 0;
        write::create_file_io(&mut whole, "/d", &n).expect("create");
        let total = whole.writes;
        for cut in 1..=total {
            let mut crashed = base.clone();
            crashed.writes = 0;
            crashed.cut_from = cut;
            let _ = write::create_file_io(&mut crashed, "/d", &n);
            crashed.cut_from = usize::MAX;
            crashed.writes = 0;
            for gone in &committed {
                write::unlink_io(&mut crashed, &format!("/d/{gone}")).expect("unlink");
            }
            let holding = fs_ntfs::read::read_dir_entries_every_block(&mut crashed, dir)
                .expect("every block")
                .len();
            let result = write::rmdir_io(&mut crashed, "/d");
            match (holding > 0, result) {
                (true, Err(_)) => refused += 1,
                (false, Ok(())) => removed += 1,
                (true, Ok(())) => {
                    panic!("create #{i}, cut {cut}/{total}: rmdir removed a directory whose allocated blocks still hold {holding} names")
                }
                (false, Err(e)) => {
                    panic!("create #{i}, cut {cut}/{total}: rmdir refused an empty directory: {e}")
                }
            }
        }
        base = whole;
        base.writes = 0;
        committed.push(n);
    }
    assert!(removed > 0, "no state had an empty directory to remove");
    assert!(
        refused > 0,
        "no cut left a block with names behind, so the case was not reached"
    );
}

// ---- salvage keeps listing what the tree no longer reaches ----------------

/// The first cut state in which a block is left allocated and replaced (the router
/// is written, the free is not): the volume, the directory, the committed names.
fn a_state_with_a_replaced_block() -> (CutMem, u64, Vec<String>) {
    let (mut base, dir) = fresh_with_dir();
    let mut committed: Vec<String> = Vec::new();
    for i in 0..CREATES.min(24) {
        let n = name(i);
        let mut whole = base.clone();
        whole.writes = 0;
        write::create_file_io(&mut whole, "/d", &n).expect("create");
        let total = whole.writes;
        for cut in (1..=total).rev() {
            let mut crashed = base.clone();
            crashed.writes = 0;
            crashed.cut_from = cut;
            let _ = write::create_file_io(&mut crashed, "/d", &n);
            crashed.cut_from = usize::MAX;
            crashed.writes = 0;
            let tree = fs_ntfs::read::read_dir_entries(&mut crashed, dir).expect("tree listing");
            let every = fs_ntfs::read::read_dir_entries_every_block(&mut crashed, dir)
                .expect("every block");
            if every.len() > tree.len() {
                return (crashed, dir, committed);
            }
        }
        base = whole;
        base.writes = 0;
        committed.push(n);
    }
    panic!("no cut left a replaced block behind");
}

/// A name removed after the cut is still in the replaced block: the tree's listing
/// has lost it, salvage's has it, once.
#[test]
fn salvage_lists_a_removed_name_the_tree_no_longer_has() {
    let (mut io, dir, committed) = a_state_with_a_replaced_block();
    let gone = committed.last().expect("a committed name").clone();
    write::unlink_io(&mut io, &format!("/d/{gone}")).expect("remove it");
    let tree: Vec<String> = fs_ntfs::read::read_dir_entries(&mut io, dir)
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(
        !tree.contains(&gone),
        "the tree's listing has the removed name"
    );
    let salvage: Vec<String> = fs_ntfs::read::read_dir_entries_for_salvage(&mut io, dir)
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(
        salvage.iter().filter(|n| **n == gone).count(),
        1,
        "salvage lists the removed name once: {salvage:?}"
    );
    assert!(
        duplicates(&salvage).is_empty(),
        "{:?}",
        duplicates(&salvage)
    );
    for kept in committed.iter().filter(|n| **n != gone) {
        assert!(salvage.contains(kept), "salvage lost {}", &kept[..5]);
    }
}

/// Once the record the removed name pointed at is reused, the name in the dead
/// block is another file's past: it is not listed.
#[test]
fn salvage_drops_a_dead_name_whose_record_has_been_reused() {
    let (mut io, dir, committed) = a_state_with_a_replaced_block();
    let gone = committed.last().expect("a committed name").clone();
    write::unlink_io(&mut io, &format!("/d/{gone}")).expect("remove it");
    // Reuse every free record with new files elsewhere, so that the freed slot is taken.
    write::mkdir_io(&mut io, "/", "other").expect("mkdir");
    for k in 0..6 {
        write::create_file_io(&mut io, "/other", &format!("n{k}")).expect("create");
    }
    let salvage: Vec<String> = fs_ntfs::read::read_dir_entries_for_salvage(&mut io, dir)
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(
        !salvage.contains(&gone),
        "a name whose record now belongs to another file is listed: {}",
        &gone[..5]
    );
}

// ---- the preflight counts each free run once ------------------------------

/// Allocate free clusters until exactly one is left.
fn leave_one_free_cluster(io: &mut CutMem) {
    use fs_ntfs::bitmap;
    let bm = bitmap::locate_bitmap_io(io).expect("bitmap");
    loop {
        let first = bitmap::find_free_run_io(io, &bm, 1, 0)
            .expect("search")
            .expect("a free cluster");
        // Searching on from the next cluster wraps round: it finds `first` again
        // only when nothing else is free.
        let other = bitmap::find_free_run_io(io, &bm, 1, first + 1)
            .expect("search")
            .expect("a free cluster");
        if other == first {
            return;
        }
        bitmap::allocate_io(io, &bm, other, 1).expect("allocate");
    }
}

/// A split takes two new blocks. With one free cluster on the volume the create
/// is refused for want of space, and nothing is written: the preflight, which
/// finds clusters without taking them, must not count the one free run twice,
/// or the file's MFT record is written before the split fails.
#[test]
fn a_split_that_needs_two_blocks_is_refused_before_anything_is_written_when_one_cluster_is_free() {
    let (mut base, _dir) = fresh_with_dir();
    // The create that splits the first leaf (create #8 in the sweeps above).
    for i in 0..8 {
        write::create_file_io(&mut base, "/d", &name(i)).expect("create");
    }
    let mut probe = base.clone();
    probe.writes = 0;
    write::create_file_io(&mut probe, "/d", &name(8)).expect("the split create");
    assert!(probe.writes >= 7, "create #8 is the one that splits");
    leave_one_free_cluster(&mut base);
    let before = base.bytes.clone();
    let result = write::create_file_io(&mut base, "/d", &name(8));
    let err = result.expect_err("a split with one free cluster cannot be made");
    assert!(
        err.to_string().contains("no") && err.to_string().to_lowercase().contains("space")
            || err.to_string().contains("index capacity"),
        "refused for want of space: {err}"
    );
    assert!(
        base.bytes == before,
        "a create refused for want of space changed the volume"
    );
}
