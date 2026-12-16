//! A volume whose next new file has to grow `$MFT` over fragmented free
//! space (#1585, STRUCT-01), made only of real files so Windows' chkdsk
//! grades nothing the fixture invented.
//!
//! `prepare IMAGE`: one-cluster files fill the volume, every second one is
//! removed so no two free clusters touch, then empty files take every
//! `$MFT` record those removals gave back. It refuses when a free run as
//! long as one growth is left. `runs IMAGE` prints how many runs
//! `$MFT:$DATA` has, so the caller can see the growth took more than one.

use fs_ntfs::attr_io::{self, AttrType};
use fs_ntfs::block_io::BlockIo;
use fs_ntfs::{bitmap, data_runs, fsck, mft_bitmap, mft_io, write};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};

struct FixtureIo {
    file: File,
    len: u64,
}

impl BlockIo for FixtureIo {
    fn read_exact_at(&mut self, offset: u64, buffer: &mut [u8]) -> Result<(), String> {
        if offset
            .checked_add(buffer.len() as u64)
            .is_none_or(|e| e > self.len)
        {
            return Err("access past fixture".into());
        }
        self.file
            .seek(SeekFrom::Start(offset))
            .map_err(|e| e.to_string())?;
        self.file.read_exact(buffer).map_err(|e| e.to_string())
    }

    fn write_all_at(&mut self, offset: u64, buffer: &[u8]) -> Result<(), String> {
        if offset
            .checked_add(buffer.len() as u64)
            .is_none_or(|e| e > self.len)
        {
            return Err("access past fixture".into());
        }
        self.file
            .seek(SeekFrom::Start(offset))
            .map_err(|e| e.to_string())?;
        self.file.write_all(buffer).map_err(|e| e.to_string())
    }

    fn size(&self) -> u64 {
        self.len
    }
}

const PER_DIR: usize = 400;

fn mft_run_count(io: &mut FixtureIo) -> Result<usize, Box<dyn std::error::Error>> {
    let (_, record) = mft_io::read_mft_record_io(io, 0)?;
    let data = attr_io::find_attribute(&record, AttrType::Data, None).ok_or("no $MFT:$DATA")?;
    let start = data.attr_offset
        + data
            .non_resident_mapping_pairs_offset
            .ok_or("$MFT:$DATA is resident")? as usize;
    Ok(data_runs::decode_runs(&record[start..data.attr_offset + data.attr_length])?.len())
}

fn prepare(io: &mut FixtureIo) -> Result<(), Box<dyn std::error::Error>> {
    fsck::prepare_rw_mount_io(io)?;
    fsck::retire_usn_journal_io(io)?;
    let bm = mft_bitmap::locate_io(io)?;
    let cluster = bm.params.cluster_size as usize;
    let growth_clusters = 64 * bm.params.file_record_size / bm.params.cluster_size;
    if cluster < bm.params.file_record_size as usize {
        return Err("a one-cluster file would stay resident and leave no hole".into());
    }
    // One-cluster files until the volume is full.
    write::mkdir_io(io, "/", "c")?;
    let payload = vec![0xc5; cluster];
    let mut count = 0usize;
    loop {
        let volume = bitmap::locate_bitmap_io(io)?;
        if bitmap::count_free_io(io, &volume)? == 0 {
            break;
        }
        let index = count + 1;
        let parent = format!("/c/{}", index / PER_DIR);
        if (index.is_multiple_of(PER_DIR) || index == 1)
            && write::mkdir_io(io, "/c", &(index / PER_DIR).to_string()).is_err()
        {
            break;
        }
        let path = format!("{parent}/{index}");
        if write::create_file_io(io, &parent, &index.to_string()).is_err() {
            break;
        }
        if write::replace_file_contents_io(io, &path, &payload).is_err() {
            write::unlink_io(io, &path)?;
            break;
        }
        count = index;
    }
    // Every second one goes: the holes are one cluster each.
    for index in (2..=count).step_by(2) {
        write::unlink_io(io, &format!("/c/{}/{index}", index / PER_DIR))?;
    }
    // Empty files take every record those removals gave back, so the next
    // file needs a record $MFT does not yet hold.
    write::mkdir_io(io, "/", "r")?;
    let bm = mft_bitmap::locate_io(io)?;
    let mut free_records = 0u64;
    for n in 24..bm.record_limit() {
        if !mft_bitmap::is_allocated_io(io, &bm, n)? {
            free_records += 1;
        }
    }
    let mut made = 0u64;
    let mut dir = usize::MAX;
    while made < free_records {
        let d = made as usize / PER_DIR;
        if d != dir {
            write::mkdir_io(io, "/r", &d.to_string())?;
            dir = d;
            made += 1;
            continue;
        }
        write::create_file_io(io, &format!("/r/{d}"), &made.to_string())?;
        made += 1;
    }
    let after = mft_bitmap::locate_io(io)?;
    if after.records != bm.records {
        return Err(format!(
            "filling the freed records grew $MFT from {} to {}",
            bm.records, after.records
        )
        .into());
    }
    for n in 24..after.record_limit() {
        if !mft_bitmap::is_allocated_io(io, &after, n)? {
            return Err(format!("record {n} is still free: $MFT is not full").into());
        }
    }
    let volume = bitmap::locate_bitmap_io(io)?;
    let free = bitmap::count_free_io(io, &volume)?;
    if free < growth_clusters {
        return Err(
            format!("{free} free clusters, fewer than one growth's {growth_clusters}").into(),
        );
    }
    if bitmap::find_free_run_io(io, &volume, growth_clusters, 0)?.is_some() {
        return Err(format!(
            "a free run of {growth_clusters} clusters is left: growth would not fragment"
        )
        .into());
    }
    let report = fsck::check_io(io)?;
    if !report.findings.is_empty() {
        return Err(format!("fsck finds the fixture unclean: {:?}", report.findings).into());
    }
    println!("{count} {free} {}", mft_run_count(io)?);
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [action, image] = args.as_slice() else {
        return Err("usage: mft_fragmented_growth_fixture prepare|runs IMAGE".into());
    };
    let file = OpenOptions::new().read(true).write(true).open(image)?;
    let len = file.metadata()?.len();
    let mut io = FixtureIo { file, len };
    match action.as_str() {
        "prepare" => prepare(&mut io)?,
        "runs" => println!("{}", mft_run_count(&mut io)?),
        _ => return Err("the action is prepare or runs".into()),
    }
    io.file.sync_all()?;
    Ok(())
}
