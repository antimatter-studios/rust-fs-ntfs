//! A healthy volume whose root also holds a regular file named `$EXTEND`
//! (#1509), as a case-sensitive driver can write beside the system
//! directory `$Extend`. Both names fold to the same upper case, so a
//! case-insensitive lookup of `$Extend` in the root can land on either.

use crate::block_io::BlockIo;
use crate::mkfs::format_filesystem;

/// An in-memory volume.
pub(crate) struct Volume {
    pub(crate) buf: Vec<u8>,
}

impl BlockIo for Volume {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        let off = offset as usize;
        buf.copy_from_slice(&self.buf[off..off + buf.len()]);
        Ok(())
    }
    fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), String> {
        let off = offset as usize;
        self.buf[off..off + buf.len()].copy_from_slice(buf);
        Ok(())
    }
    fn size(&self) -> u64 {
        self.buf.len() as u64
    }
}

/// A fresh 64 MiB volume.
pub(crate) fn fresh() -> Volume {
    const SIZE: u64 = 64 << 20;
    let mut dev = Volume {
        buf: vec![0; SIZE as usize],
    };
    format_filesystem(&mut dev, SIZE, 4096, 4096, None, Some(1)).unwrap();
    dev
}

/// Put a regular file named `$EXTEND` in the root of `dev`, and return its
/// record number. The writer refuses a name equal to another but for case,
/// so the file is made as `$EXTENC`, which sorts just before `$Extend`, and
/// its name is then patched in its `$FILE_NAME` and its root index entry.
/// It keeps the place `$EXTENC` had, ahead of `$Extend`, so a lookup that
/// takes the first case-insensitive match finds this file.
pub(crate) fn plant<T: BlockIo + ?Sized>(dev: &mut T) -> u64 {
    let record = crate::write::create_file_io(dev, "/", "$EXTENC").unwrap();
    crate::mft_io::update_mft_record_io(dev, record, |bytes| {
        crate::index_io::rename_filename_attribute_same_length(bytes, "$EXTENC", "$EXTEND")
    })
    .unwrap();
    let root = u64::from(crate::mkfs::rec::ROOT);
    crate::mft_io::update_mft_record_io(dev, root, |bytes| {
        let entry = crate::index_io::find_index_entry(bytes, "$EXTENC", None)?
            .expect("root entry for the regular file");
        crate::index_io::rename_index_entry_same_length(bytes, &entry, "$EXTEND")
    })
    .unwrap();
    record
}

/// [`fresh`] with [`plant`] done.
pub(crate) fn volume() -> Volume {
    let mut dev = fresh();
    plant(&mut dev);
    dev
}
