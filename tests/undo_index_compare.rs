use crate::common::temp_image_path;

// Keep the observer’s libtest name stable across the target consolidation.
#[allow(clippy::module_inception)]
#[path = "../examples/undo_index_compare/observer.rs"]
mod undo_index_compare;
