#![no_main]
//! The structure-aware explorer (#483): a seed volume, its records and
//! index blocks mutated field by field with their fixups kept valid, read,
//! written to and read again. The input is the recipe; see
//! `fuzz/shared/structured.rs`.
use fs_ntfs_fuzz::structured;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

fuzz_target!(|recipe: &[u8]| {
    static SEEDS: OnceLock<Vec<structured::Seed>> = OnceLock::new();
    let seeds = SEEDS.get_or_init(|| {
        let fuzz = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        // The explorer's own seed volume lives on disk beside the corpus,
        // one per process, and is unlinked once open where the platform
        // allows it, so a killed run leaves nothing behind.
        let own = fuzz.join(format!("target/structured-own-{}.img", std::process::id()));
        if let Some(dir) = own.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let seeds = structured::volumes(&fuzz.join("corpus/image"), &own);
        #[cfg(unix)]
        let _ = std::fs::remove_file(&own);
        seeds
    });
    structured::explore(seeds, recipe);
});
