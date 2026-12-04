/* Independent C-compiler view of every struct in include/fs_ntfs.h.
 *
 * Prints one `struct.field=offset` line per field and one `struct=size`
 * line per struct. src/c_abi_layout.rs compiles this with the platform's C
 * compiler and compares each line with the Rust #[repr(C)] type, so the
 * layout claim is checked by a compiler that shares no code with the crate,
 * on whichever target the test runs (Linux x86_64 and little-endian ARM64 in
 * CI). Header-only: it links nothing from the library. */
#include <stddef.h>
#include <stdio.h>
#include "fs_ntfs.h"

#define SIZE(t, name) printf("%s=%zu\n", name, sizeof(t))
#define ALIGN(t, name) printf("%s.align=%zu\n", name, _Alignof(t))
#define OFF(t, name, f) printf("%s.%s=%zu\n", name, #f, offsetof(t, f))

int main(void) {
    printf("FS_NTFS_DIRENT_NAME_BYTES=%d\n", FS_NTFS_DIRENT_NAME_BYTES);
    SIZE(fs_ntfs_file_type_t, "file_type");

    SIZE(fs_ntfs_attr_t, "attr"); ALIGN(fs_ntfs_attr_t, "attr");
    OFF(fs_ntfs_attr_t, "attr", file_record_number);
    OFF(fs_ntfs_attr_t, "attr", size);
    OFF(fs_ntfs_attr_t, "attr", atime_sec);
    OFF(fs_ntfs_attr_t, "attr", mtime_sec);
    OFF(fs_ntfs_attr_t, "attr", ctime_sec);
    OFF(fs_ntfs_attr_t, "attr", crtime_sec);
    OFF(fs_ntfs_attr_t, "attr", atime_nsec);
    OFF(fs_ntfs_attr_t, "attr", mtime_nsec);
    OFF(fs_ntfs_attr_t, "attr", ctime_nsec);
    OFF(fs_ntfs_attr_t, "attr", crtime_nsec);
    OFF(fs_ntfs_attr_t, "attr", mode);
    OFF(fs_ntfs_attr_t, "attr", link_count);
    OFF(fs_ntfs_attr_t, "attr", file_type);
    OFF(fs_ntfs_attr_t, "attr", attributes);

    SIZE(fs_ntfs_dirent_t, "dirent"); ALIGN(fs_ntfs_dirent_t, "dirent");
    OFF(fs_ntfs_dirent_t, "dirent", file_record_number);
    OFF(fs_ntfs_dirent_t, "dirent", file_type);
    OFF(fs_ntfs_dirent_t, "dirent", name_len);
    OFF(fs_ntfs_dirent_t, "dirent", name);

    SIZE(fs_ntfs_volume_info_t, "volume_info"); ALIGN(fs_ntfs_volume_info_t, "volume_info");
    OFF(fs_ntfs_volume_info_t, "volume_info", volume_name);
    OFF(fs_ntfs_volume_info_t, "volume_info", cluster_size);
    OFF(fs_ntfs_volume_info_t, "volume_info", total_clusters);
    OFF(fs_ntfs_volume_info_t, "volume_info", ntfs_version_major);
    OFF(fs_ntfs_volume_info_t, "volume_info", ntfs_version_minor);
    OFF(fs_ntfs_volume_info_t, "volume_info", serial_number);
    OFF(fs_ntfs_volume_info_t, "volume_info", total_size);

    SIZE(fs_ntfs_volume_info_v2_t, "volume_info_v2"); ALIGN(fs_ntfs_volume_info_v2_t, "volume_info_v2");
    OFF(fs_ntfs_volume_info_v2_t, "volume_info_v2", volume_name);
    OFF(fs_ntfs_volume_info_v2_t, "volume_info_v2", cluster_size);
    OFF(fs_ntfs_volume_info_v2_t, "volume_info_v2", total_clusters);
    OFF(fs_ntfs_volume_info_v2_t, "volume_info_v2", ntfs_version_major);
    OFF(fs_ntfs_volume_info_v2_t, "volume_info_v2", ntfs_version_minor);
    OFF(fs_ntfs_volume_info_v2_t, "volume_info_v2", serial_number);
    OFF(fs_ntfs_volume_info_v2_t, "volume_info_v2", total_size);
    OFF(fs_ntfs_volume_info_v2_t, "volume_info_v2", volume_flags);
    OFF(fs_ntfs_volume_info_v2_t, "volume_info_v2", is_dirty);
    OFF(fs_ntfs_volume_info_v2_t, "volume_info_v2", _pad);
    OFF(fs_ntfs_volume_info_v2_t, "volume_info_v2", mft_record_size);
    OFF(fs_ntfs_volume_info_v2_t, "volume_info_v2", bytes_per_sector);

    SIZE(fs_ntfs_blockdev_cfg_t, "blockdev_cfg"); ALIGN(fs_ntfs_blockdev_cfg_t, "blockdev_cfg");
    OFF(fs_ntfs_blockdev_cfg_t, "blockdev_cfg", read);
    OFF(fs_ntfs_blockdev_cfg_t, "blockdev_cfg", context);
    OFF(fs_ntfs_blockdev_cfg_t, "blockdev_cfg", size_bytes);
    OFF(fs_ntfs_blockdev_cfg_t, "blockdev_cfg", write);

    SIZE(fs_ntfs_sd_error_t, "sd_error"); ALIGN(fs_ntfs_sd_error_t, "sd_error");
    OFF(fs_ntfs_sd_error_t, "sd_error", offset);
    OFF(fs_ntfs_sd_error_t, "sd_error", kind);

    SIZE(fs_ntfs_sd_acl_t, "sd_acl"); ALIGN(fs_ntfs_sd_acl_t, "sd_acl");
    OFF(fs_ntfs_sd_acl_t, "sd_acl", offset);
    OFF(fs_ntfs_sd_acl_t, "sd_acl", size);
    OFF(fs_ntfs_sd_acl_t, "sd_acl", ace_count);
    OFF(fs_ntfs_sd_acl_t, "sd_acl", revision);
    OFF(fs_ntfs_sd_acl_t, "sd_acl", state);

    SIZE(fs_ntfs_sd_info_t, "sd_info"); ALIGN(fs_ntfs_sd_info_t, "sd_info");
    OFF(fs_ntfs_sd_info_t, "sd_info", revision);
    OFF(fs_ntfs_sd_info_t, "sd_info", resource_manager_control);
    OFF(fs_ntfs_sd_info_t, "sd_info", control);
    OFF(fs_ntfs_sd_info_t, "sd_info", owner_offset);
    OFF(fs_ntfs_sd_info_t, "sd_info", owner_len);
    OFF(fs_ntfs_sd_info_t, "sd_info", group_offset);
    OFF(fs_ntfs_sd_info_t, "sd_info", group_len);
    OFF(fs_ntfs_sd_info_t, "sd_info", sacl);
    OFF(fs_ntfs_sd_info_t, "sd_info", dacl);

    SIZE(fs_ntfs_sd_ace_t, "sd_ace"); ALIGN(fs_ntfs_sd_ace_t, "sd_ace");
    OFF(fs_ntfs_sd_ace_t, "sd_ace", offset);
    OFF(fs_ntfs_sd_ace_t, "sd_ace", size);
    OFF(fs_ntfs_sd_ace_t, "sd_ace", ace_type);
    OFF(fs_ntfs_sd_ace_t, "sd_ace", flags);
    OFF(fs_ntfs_sd_ace_t, "sd_ace", decoded);
    OFF(fs_ntfs_sd_ace_t, "sd_ace", is_object);
    OFF(fs_ntfs_sd_ace_t, "sd_ace", mask);
    OFF(fs_ntfs_sd_ace_t, "sd_ace", object_flags);
    OFF(fs_ntfs_sd_ace_t, "sd_ace", sid_offset);
    OFF(fs_ntfs_sd_ace_t, "sd_ace", sid_len);
    OFF(fs_ntfs_sd_ace_t, "sd_ace", data_offset);
    OFF(fs_ntfs_sd_ace_t, "sd_ace", data_len);
    OFF(fs_ntfs_sd_ace_t, "sd_ace", object_type);
    OFF(fs_ntfs_sd_ace_t, "sd_ace", inherited_object_type);

    SIZE(fs_ntfs_standard_info_t, "standard_info"); ALIGN(fs_ntfs_standard_info_t, "standard_info");
    OFF(fs_ntfs_standard_info_t, "standard_info", creation_time);
    OFF(fs_ntfs_standard_info_t, "standard_info", modification_time);
    OFF(fs_ntfs_standard_info_t, "standard_info", mft_modification_time);
    OFF(fs_ntfs_standard_info_t, "standard_info", access_time);
    OFF(fs_ntfs_standard_info_t, "standard_info", file_attributes);
    OFF(fs_ntfs_standard_info_t, "standard_info", maximum_versions);
    OFF(fs_ntfs_standard_info_t, "standard_info", version_number);
    OFF(fs_ntfs_standard_info_t, "standard_info", class_id);
    OFF(fs_ntfs_standard_info_t, "standard_info", owner_id);
    OFF(fs_ntfs_standard_info_t, "standard_info", security_id);
    OFF(fs_ntfs_standard_info_t, "standard_info", quota);
    OFF(fs_ntfs_standard_info_t, "standard_info", usn);
    OFF(fs_ntfs_standard_info_t, "standard_info", has_v3);
    OFF(fs_ntfs_standard_info_t, "standard_info", _pad);
    return 0;
}
