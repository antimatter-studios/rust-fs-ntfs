//! Integration tests share one libtest executable. Select a file with
//! `cargo test --test main -- module_name::`. Cargo.toml lists the exceptions.

mod access_check_windows_oracle;
mod ads;
mod ads_combinatorics;
mod ads_comprehensive;
#[cfg(feature = "ffi")]
mod all_images_rw_smoke;
mod allocation_bounds;
mod allocation_from_records_windows;
mod attr_resize;
mod attribute_list_creation;
mod attribute_list_directory_ea;
mod attribute_list_directory_reparse;
mod attribute_list_ea;
mod attribute_list_fragmented_data;
mod attribute_list_link;
mod attribute_list_object_id;
mod attribute_list_records_refuse_changes;
mod attribute_list_rename;
mod attribute_list_reparse;
mod attribute_list_reparse_names;
mod attribute_list_split;
mod attribute_list_split_compressed;
mod attribute_list_split_ea_rewrite;
mod attribute_list_split_extents_resize;
mod attribute_list_split_named_stream_rewrite;
mod attribute_list_split_run_list;
mod attribute_list_unlink;
mod attribute_list_unnamed_data;
mod attribute_order;
mod attrlist_name_order_windows;
mod bitmap;
mod boot_sector_geometry;
mod boundary_sizes;
#[cfg(feature = "ffi")]
mod c_errno_transport;
mod caller_access;
#[cfg(feature = "ffi")]
mod capi_ads;
#[cfg(feature = "ffi")]
mod capi_create;
#[cfg(feature = "ffi")]
mod capi_ea;
#[cfg(feature = "ffi")]
mod capi_fs_core_rw;
#[cfg(feature = "ffi")]
mod capi_fsck;
#[cfg(feature = "ffi")]
mod capi_fsck_callbacks;
#[cfg(feature = "ffi")]
mod capi_fsck_fs_core_device;
#[cfg(feature = "ffi")]
mod capi_handle_rw;
#[cfg(feature = "ffi")]
mod capi_link;
#[cfg(feature = "ffi")]
mod capi_missing_path_not_found;
#[cfg(feature = "ffi")]
mod capi_readlink;
#[cfg(feature = "ffi")]
mod capi_remove;
#[cfg(feature = "ffi")]
mod capi_rename;
#[cfg(feature = "ffi")]
mod capi_rename_overwrite;
#[cfg(feature = "ffi")]
mod capi_reparse;
#[cfg(feature = "ffi")]
mod capi_security_descriptor;
#[cfg(feature = "ffi")]
mod capi_write_content;
#[cfg(feature = "ffi")]
mod capi_write_truncate;
#[cfg(feature = "ffi")]
mod capi_write_variants;
#[cfg(feature = "ffi")]
mod capi_write_w1;
#[cfg(feature = "ffi")]
mod capi_zero_length_writes;
mod case_differing_path;
mod check_io_attribute_list_attributes;
mod check_io_attribute_list_records;
mod check_io_cluster_accounting;
mod check_io_file_name_index;
mod check_io_link_count;
mod check_io_names_in_folders;
mod check_io_quota_drift;
mod check_io_reads_attribute_structure;
mod ci_profile;
mod cli_fsck;
mod cli_import_interrupted;
mod cli_listed_data_extension;
mod cli_ls_recursive_faults;
mod cli_missing_paths;
mod cli_rescue;
mod cli_transfer_metadata;
mod cli_tree_transfers;
mod cli_verbs;
mod cli_write_atomic;
mod cluster_size_matrix;
mod common;
mod common_initialized_size;
mod compare_names_ordinal;
mod corruption_fuzz;
mod corruption_resistance;
mod data_runs;
mod deep;
mod deprecated_names;
mod descriptor_edit_volume;
mod directory_growth_independent_reader;
mod ea_combinatorics;
mod ea_information_windows_oracle;
mod ea_names_windows_oracle;
mod empty_index_root_promoted;
mod end_to_end_workflows;
#[cfg(feature = "ffi")]
mod errno_as_data;
#[cfg(feature = "ffi")]
mod errno_companion;
#[cfg(feature = "ffi")]
mod errno_kinds;
mod error_paths;
mod extend_view_indexes;
mod facade;
mod ffi_is_opt_in;
mod field_exhaustion_ea;
mod field_exhaustion_fn;
mod field_exhaustion_objid;
mod field_exhaustion_reparse;
mod field_exhaustion_si;
mod file_carving_windows;
#[cfg(feature = "ffi")]
mod filtered_views_keep_identity;
mod fixture_4kn_windows;
mod format_populate_remount;
mod fragmented_indx_fixture;
#[cfg(feature = "ffi")]
mod fsck;
mod hardlink_readonly_index_windows;
mod hardlink_scenarios;
mod header_validation;
#[cfg(feature = "ffi")]
mod hibernated_volume;
mod image_compare;
mod independent_reader_index_vcn;
mod index_bitmap_growth;
mod index_bitmap_nonresident;
mod index_entry_carries_file_size;
mod index_lookup_descent;
mod index_name_collation;
mod index_root_bounds;
mod index_root_in_extension_record;
mod index_split_power_cut;
mod indx_insert_bounds;
mod indx_insert_interior;
mod initialized_length;
mod integration;
mod interior_index_entries_removed;
mod journal_evidence_readonly;
mod large_directory;
mod large_file;
mod layers_conformance;
mod layers_salvage;
mod layers_windows;
mod list_ea_keys;
mod list_named_streams;
mod list_named_streams_attribute_list;
#[cfg(feature = "ffi")]
mod listing_hides_metafiles;
mod logfile_record_view;
mod logfile_state;
mod logfile_write;
mod long_names;
mod manyfiles;
mod mapping_pairs_grow;
mod metadata_manifest;
mod metafiles_refuse_writes;
mod mft_fragmented_growth;
mod mft_inventory_windows_oracle;
mod mft_io;
mod mft_mirror_windows;
mod mftmirr_extent;
mod mftmirr_freshness;
mod mftmirr_windows_oracle;
mod mkfs_bin_smoke;
mod mkfs_plan_agreement;
mod mkfs_quota_matches_windows;
#[cfg(feature = "ffi")]
mod mkfs_roundtrip;
mod mkfs_small_records;
mod name_and_attribute_validation;
mod native_read_fixtures;
mod non_resident_ea;
mod ntfs3g_populated;
#[cfg(feature = "ffi")]
mod object_id;
mod one_binary_on_path;
mod op_sequence_generator;
mod op_sequence_readback;
mod op_sequence_reference_model;
#[cfg(feature = "ffi")]
mod path_dots;
#[cfg(feature = "ffi")]
mod positional_writes;
mod posix_mode;
mod quota_charge;
mod quota_limits_windows_capture;
mod quota_tables;
mod read_attributes;
mod read_file_names;
mod read_only_sources;
mod read_path_cost;
mod read_run_bounds;
mod read_si_full;
#[cfg(feature = "ffi")]
mod readdir_dots;
#[cfg(feature = "ffi")]
mod readlink;
#[cfg(feature = "ffi")]
mod readlink_windows_oracle;
mod record_sequence_reuse;
mod refusals_name_their_operation;
mod refused_stream_rewrite_keeps_stream;
mod release_attestation;
mod remount_consistency;
mod rename_keeps_index_order;
mod rename_other_length_in_indexed_directory;
mod rename_rederives_namespace;
#[cfg(feature = "ffi")]
mod repair_in_place_identity;
mod repair_journal;
mod repair_journal_location;
mod repair_open_exclusive;
mod repair_plan_copy;
mod repair_plan_file;
mod repair_plan_source;
mod repair_plan_unit;
mod replace_contents;
#[cfg(feature = "ffi")]
mod replay_hibernation_order;
mod replay_leaves_clean_log;
mod replay_mirror_second_cut;
mod rescue_device_sector;
mod rescue_export;
mod rescue_export_windows;
#[cfg(feature = "harness")]
mod rescue_scan;
mod rescue_scan_windows;
mod reserved_records_not_allocated;
mod resident_resize_by_record;
mod resident_threshold;
mod reusable_workflow_grants;
mod rewrite_nonresident_contents;
mod salvage_streams_windows;
mod security_descriptor_windows_oracle;
#[cfg(feature = "ffi")]
mod security_id;
mod security_id_must_exist;
#[cfg(feature = "ffi")]
mod set_object_id_extended_h;
mod slice_device;
mod small_records_4kn_windows;
mod sparse;
mod sparse_write;
mod stale_index_entry;
mod stream_names_fold_case;
mod symlink_separators;
mod symlink_variants;
mod temp_image_policy;
mod three_api;
mod unchecked_multiplies;
mod undo_index_compare;
mod unicode;
mod unix_metadata;
mod upcase;
mod usn_cursor_read_probe_windows;
mod usn_cursor_windows_capture;
mod usn_image_windows_oracle;
#[cfg(feature = "ffi")]
mod usn_journal_windows_oracle;
mod usn_windows_capture;
mod view_index_spilled;
#[cfg(feature = "ffi")]
mod volume_info_v2;
#[cfg(feature = "ffi")]
mod volume_label;
#[cfg(feature = "ffi")]
mod volume_stats;
mod win32_reserved_names;
#[cfg(feature = "ffi")]
mod windows_interrupted_fixture;
#[cfg(feature = "ffi")]
mod wof_read;
mod write_4kn_windows;
mod write_ads;
mod write_ads_promote;
mod write_attrs;
mod write_content;
mod write_create;
mod write_ea;
mod write_grow;
mod write_link;
mod write_mkdir;
mod write_move_directory;
mod write_promote;
mod write_rename;
mod write_rename_varlen;
mod write_reparse;
mod write_resident_contents;
mod write_rmdir;
mod write_root_ops;
mod write_run_bounds;
mod write_times;
mod write_transform_guards;
mod write_truncate;
mod write_unlink;
mod writes_advance_times;
