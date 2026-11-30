#![allow(dead_code)]

pub use crate::test_scratch::temp_image_path;

#[path = "../tests/common/small_file.rs"]
mod small_file;
use small_file::IMAGE_CHUNK_SIZE;

#[path = "../tests/common/image.rs"]
mod image;
#[cfg(windows)]
use image::mark_sparse;
pub use image::{
    assert_images_equal, copy_sparse, first_image_difference, snapshot_image, ImageDifference,
    ImageSnapshot,
};

use crate::block_io::BlockIo;

#[path = "../tests/common/scratch_volume.rs"]
mod scratch_volume;
#[allow(unused_imports)]
pub use scratch_volume::ScratchVolume;
