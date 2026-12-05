/*
 * C consumer of the error transport (#1464 AC02).
 *
 * Links the staticlib, drives each failure the header documents through
 * the C ABI, and prints one line per case:
 *
 *     case<TAB>got<TAB>want<TAB>message
 *
 * `want` is the value of the documented code in THIS compiler's
 * <errno.h>, so a code that crossed the ABI as some other platform's
 * number, or not at all, shows as got != want. tests/c_errno_transport.rs
 * builds and runs it and checks every line.
 *
 * argv[1]: a freshly formatted NTFS image. argv[2]: a file that is not a
 *          volume (zero-filled).
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fs_ntfs.h"

static const char *img;

static void report(const char *name, int want) {
    const char *msg = fs_ntfs_last_error();
    printf("%s\t%d\t%d\t%s\n", name, fs_ntfs_last_errno(), want, msg ? msg : "(null)");
}

static void must(int ok, const char *what) {
    if (!ok) {
        fprintf(stderr, "setup failed: %s: %s\n", what, fs_ntfs_last_error());
        exit(2);
    }
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s IMAGE NOT-A-VOLUME\n", argv[0]);
        return 2;
    }
    img = argv[1];

    fs_ntfs_clear_last_error();
    report("cleared", 0);

    must(fs_ntfs_mount(NULL) == NULL, "mount(NULL) returned a handle");
    report("EINVAL", EINVAL);

    must(fs_ntfs_unlink(img, "/missing") == -1, "unlink of a missing name");
    report("ENOENT", ENOENT);

    must(fs_ntfs_create_file(img, "/", "f") >= 0, "create /f");
    report("success", 0);

    must(fs_ntfs_create_file(img, "/", "f") == -1, "second create /f");
    report("EEXIST", EEXIST);

    must(fs_ntfs_create_file(img, "/f", "x") == -1, "create under a file");
    report("ENOTDIR", ENOTDIR);

    must(fs_ntfs_mkdir(img, "/", "d") >= 0, "mkdir /d");
    must(fs_ntfs_create_file(img, "/d", "g") >= 0, "create /d/g");

    must(fs_ntfs_unlink(img, "/d") == -1, "unlink of a directory");
    report("EISDIR", EISDIR);

    must(fs_ntfs_rmdir(img, "/d") == -1, "rmdir of a non-empty directory");
    report("ENOTEMPTY", ENOTEMPTY);

    must(fs_ntfs_rename(img, "/", "x") == -1, "rename of the root");
    report("EPERM", EPERM);

    must(fs_ntfs_create_symlink(img, "/", "s", "a-target-of-20-bytes", 1) >= 0, "symlink /s");
    {
        fs_ntfs_fs_t *fs = fs_ntfs_mount(img);
        char small[4];
        must(fs != NULL, "mount");
        must(fs_ntfs_readlink(fs, "/s", small, sizeof small) == -1, "readlink into 4 bytes");
        report("ERANGE", ERANGE);
        fs_ntfs_umount(fs);
    }

    {
        size_t n = 64u * 1024 * 1024;
        void *big = calloc(1, n);
        must(big != NULL, "calloc");
        must(fs_ntfs_write_file_contents(img, "/f", big, n) == -1, "write past the volume");
        free(big);
        report("ENOSPC", ENOSPC);
    }

    must(fs_ntfs_mount(argv[2]) == NULL, "mount of a zero-filled file");
    report("EIO", EIO);

    return 0;
}
