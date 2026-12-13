#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // THE INVENTORY'S LINK DECODER WALKS ATTRIBUTES BY LENGTHS THE RECORD
    // DECLARES (#1588, RESCUE-07): the first-attribute offset, each
    // attribute length and each $FILE_NAME value offset, size and name
    // length come from a record the inventory reads off a damaged volume.
    // It must return, flag damage, and never hand back more names than the
    // bytes hold.
    let (links, damaged) = fs_ntfs::mft_inventory::decode_links(data);
    let named: usize = links.iter().map(|l| 0x42 + 2 * l.name.len()).sum();
    assert!(damaged || named <= data.len());
});
