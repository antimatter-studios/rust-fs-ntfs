//! Fragment a scratch fixture without forcing each setup write to disk.

#[path = "counted_saves.rs"]
mod counted_saves;

use counted_saves::UnsyncedIo;
use fs_ntfs::{bitmap, write};
use std::path::Path;

/// The longest run of free clusters on the volume.
fn longest_free_run(io: &mut UnsyncedIo) -> u64 {
    let bm = bitmap::locate_bitmap_io(io).expect("locate $Bitmap");
    let (mut lo, mut hi) = (0u64, bm.total_bits);
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        let found = bitmap::find_free_run_io(io, &bm, mid, 0).expect("scan $Bitmap");
        if found.is_some() {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

/// Cut the volume's free space into one-cluster holes: `2 * holes`
/// one-cluster files, every free run longer than one cluster filled by a
/// file of its own, then every other one-cluster file unlinked.
pub fn fragment_free_space(img: &str, holes: usize, cluster: u32) -> u64 {
    let mut io = UnsyncedIo::open_scratch(Path::new(img)).expect("open_rw");
    let one = vec![0xC5u8; cluster as usize];
    for i in 0..2 * holes {
        let name = format!("c{i}");
        write::create_file_io(&mut io, "/", &name).expect("create a one-cluster file");
        io.assert_saved();
        write::write_file_contents_io(&mut io, &format!("/{name}"), &one)
            .expect("write a one-cluster file");
        io.assert_saved();
    }
    let mut fill = 0;
    loop {
        let longest = longest_free_run(&mut io);
        if longest < 2 {
            break;
        }
        let name = format!("fill{fill}");
        write::create_file_io(&mut io, "/", &name).expect("create a filler");
        io.assert_saved();
        write::write_file_contents_io(
            &mut io,
            &format!("/{name}"),
            &vec![0x3Cu8; (longest * cluster as u64) as usize],
        )
        .unwrap_or_else(|e| panic!("fill a free run of {longest} clusters: {e}"));
        io.assert_saved();
        fill += 1;
    }
    for i in (1..2 * holes).step_by(2) {
        write::unlink_io(&mut io, &format!("/c{i}")).expect("unlink a one-cluster file");
        io.assert_saved();
    }
    io.persist().expect("sync the fragmented fixture");
    longest_free_run(&mut io)
}
