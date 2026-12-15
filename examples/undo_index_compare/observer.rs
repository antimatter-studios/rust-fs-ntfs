use fs_ntfs::block_io::BlockIo;

/// The block at `at`, with its fixups undone, its update sequence number
/// blanked and its LSN zeroed.
pub(super) fn normalised<I: BlockIo>(
    io: &mut I,
    at: u64,
    len: usize,
    sector: u16,
) -> Result<Vec<u8>, String> {
    let mut block = vec![0u8; len];
    io.read_exact_at(at, &mut block)?;
    if &block[..4] != b"INDX" {
        return Ok(block);
    }
    fs_ntfs::mft_io::apply_fixup_on_read_magic(&mut block, sector, b"INDX")
        .map_err(|e| format!("block at {at:#x}: {e}"))?;
    let usa = u16::from_le_bytes([block[4], block[5]]) as usize;
    block[usa..usa + 2].fill(0);
    block[8..16].fill(0);
    Ok(block)
}

/// Passes every write through and remembers each `INDX` block in it that
/// carries `stamp`: its offset and its size from its own header.
pub(super) struct RecordUndo<'a, I: BlockIo> {
    pub(super) io: &'a mut I,
    pub(super) stamp: u64,
    pub(super) blocks: Vec<(u64, usize)>,
}

impl<I: BlockIo> BlockIo for RecordUndo<'_, I> {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        self.io.read_exact_at(offset, buf)
    }

    fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), String> {
        self.io.write_all_at(offset, buf)?;
        // A block starts on a sector; its LSN sits at offset 8 and its
        // allocated size at offset 0x20 of its first sector, which fixups
        // never touch.
        for (i, s) in buf.as_chunks::<512>().0.iter().enumerate() {
            if &s[..4] == b"INDX" && u64::from_le_bytes(s[8..16].try_into().unwrap()) == self.stamp
            {
                let alloc = u32::from_le_bytes(s[0x20..0x24].try_into().unwrap()) as usize;
                self.blocks.push((offset + (i * 512) as u64, alloc + 0x18));
            }
        }
        Ok(())
    }

    fn size(&self) -> u64 {
        self.io.size()
    }

    fn sync(&mut self) -> Result<(), String> {
        self.io.sync()
    }

    fn can_sync(&self) -> bool {
        self.io.can_sync()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fs_ntfs::block_io::PathIo;
    use std::fs::File;
    use std::path::Path;
    use std::process::Command;

    #[test]
    fn windows_index_header_records_the_full_undo_block() {
        let fixture = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test-disks/windows-interrupted-1.recovered.img.gz"
        );
        let output = Command::new("gzip")
            .args(["-dc", fixture])
            .output()
            .expect("run gzip for the Windows-authored fixture");
        assert!(
            output.status.success(),
            "decompress {fixture}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let block = output
            .stdout
            .as_chunks::<4096>()
            .0
            .iter()
            .find(|block| &block[..4] == b"INDX" && block[0x24..0x28] == [0; 4])
            .expect("a Windows-authored leaf index block");
        assert_eq!(u16::from_le_bytes(block[6..8].try_into().unwrap()), 9);
        assert_eq!(
            u32::from_le_bytes(block[0x20..0x24].try_into().unwrap()),
            4096 - 0x18
        );
        let path = super::super::temp_image_path("undo_index_compare_windows");
        let file = File::create(&path).expect("create observer backing image");
        file.set_len(8192).expect("size observer backing image");
        drop(file);
        let mut io = PathIo::open_rw(Path::new(&path)).expect("open observer backing image");
        let stamp = u64::from_le_bytes(block[8..16].try_into().unwrap());
        let mut observer = RecordUndo {
            io: &mut io,
            stamp,
            blocks: Vec::new(),
        };
        observer
            .write_all_at(512, block)
            .expect("observe the Windows block");
        assert_eq!(observer.blocks, vec![(512, block.len())]);
        let (offset, length) = observer.blocks[0];
        let normalised = normalised(&mut io, offset, length, 512)
            .expect("normalise the entire Windows-authored index block");
        assert_eq!(normalised.len(), block.len());
        assert_eq!(&normalised[8..16], &[0; 8]);
    }
}
