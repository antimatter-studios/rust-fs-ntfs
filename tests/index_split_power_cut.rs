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
