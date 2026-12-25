# Native NTFS EAs are metadata; one selected value is raw content.
source "$(dirname "$0")/lib.sh"

img="$SANDBOX/xattr.img"
mkfs.ntfs -q --size 64M "$img" >/dev/null 2>&1
check "mkfs made the image" test $? -eq 0
printf content | fs.ntfs "$img" write /plain >/dev/null 2>&1
check "write made a file" test $? -eq 0
fs.ntfs "$img" mkdir /dir >/dev/null 2>&1
check "mkdir made a directory" test $? -eq 0
copy_image "$img" "$SANDBOX/before.img"
for item in /plain /PLAIN /dir /; do
    fs.ntfs "$img" xattr "$item" >"$SANDBOX/out" 2>"$SANDBOX/err"
    check "xattr $item succeeds" test $? -eq 0
    jq_check "xattr $item has no EAs" '. == []' "$SANDBOX/out"
    check "xattr $item has no stderr" test ! -s "$SANDBOX/err"
done
fs.ntfs "$img" xattr --text /plain >"$SANDBOX/out" 2>"$SANDBOX/err"
check "text listing succeeds" test $? -eq 0
check "empty text listing has no stderr" test ! -s "$SANDBOX/err"
for item in /plain /missing; do
    printf kept >"$SANDBOX/dest"
    fs.ntfs "$img" xattr "$item" user.absent -o "$SANDBOX/dest" >"$SANDBOX/out" 2>"$SANDBOX/err"
    check "missing EA or path fails" test $? -eq 1
    check "refusal emits no stdout" test ! -s "$SANDBOX/out"
    if [ "$item" = /missing ]; then
        jq_check "a missing path is the not_found kind" '.code == 1 and .kind == "not_found"' "$SANDBOX/err"
    else
        jq_check "a missing EA keeps its own error, with no kind" \
            '.code == 1 and .kind == null and (.error|contains("not found"))' "$SANDBOX/err"
    fi
    check "refusal preserves the destination" test "$(cat "$SANDBOX/dest")" = kept
    check "refusal leaves no partial file" test ! -e "$SANDBOX/dest.partial"
done
fs.ntfs "$img" xattr /plain user.absent >"$SANDBOX/out" 2>"$SANDBOX/err"
check "missing name fails" test $? -eq 1
jq_check "missing name is named in the error" '.error|contains("user.absent")' "$SANDBOX/err"
fs.ntfs "$img" xattr /missing >"$SANDBOX/out" 2>"$SANDBOX/err"
check "missing listing path fails" test $? -eq 1
check "missing listing path has no stdout" test ! -s "$SANDBOX/out"
jq_check "missing listing path is the not_found kind" '.code == 1 and .kind == "not_found"' "$SANDBOX/err"
for args in '' '/plain -o dest' '/plain user.a extra'; do
    # Intentional word splitting supplies each wrong command line.
    fs.ntfs "$img" xattr $args >"$SANDBOX/out" 2>"$SANDBOX/err"
    check "wrong arguments fail with usage" test $? -eq 2
    check "wrong arguments emit no stdout" test ! -s "$SANDBOX/out"
done
dd if=/dev/zero of="$SANDBOX/disk.img" bs=4096 count=1 2>/dev/null
cat "$img" >>"$SANDBOX/disk.img"
copy_image "$SANDBOX/disk.img" "$SANDBOX/disk-before.img"
fs.ntfs "$SANDBOX/disk.img" xattr --offset 4096 /plain >"$SANDBOX/out" 2>"$SANDBOX/err"
check "xattr honors the device offset" test $? -eq 0
jq_check "offset listing is empty" '. == []' "$SANDBOX/out"
check "all reads and refusals preserve the image" cmp -s "$img" "$SANDBOX/before.img"
check "offset reads preserve the disk" cmp -s "$SANDBOX/disk.img" "$SANDBOX/disk-before.img"

# ntfs-3g presents NTFS named streams as user.* xattrs, and the checker contract
# says the one stream is the operand for both verb families.
command -v ntfscp >/dev/null 2>&1 || {
    fail "ntfscp missing: install ntfs-3g"
    finish
}
printf seed >"$SANDBOX/seed"
ntfscp -N capability "$img" "$SANDBOX/seed" /plain >"$SANDBOX/setup" 2>&1
status=$?
check "ntfscp authored the capability stream ($(cat "$SANDBOX/setup"))" test "$status" -eq 0
copy_image "$img" "$SANDBOX/stream-before.img"
fs.ntfs "$img" xattr /plain >"$SANDBOX/out" 2>"$SANDBOX/err"
check "xattr listing with a named stream succeeds" test $? -eq 0
check "stream listing has no stderr" test ! -s "$SANDBOX/err"
jq_check "named stream is listed as user.capability with its size" \
    '[.[] | select(.name == "user.capability" and .size == 4)] | length == 1' "$SANDBOX/out"
fs.ntfs "$img" xattr /plain user.capability >"$SANDBOX/out" 2>"$SANDBOX/err"
check "xattr reads the named stream as user.capability" test $? -eq 0
check "stream read writes the stream bytes" cmp -s "$SANDBOX/seed" "$SANDBOX/out"
check "stream read has no stderr" test ! -s "$SANDBOX/err"
fs.ntfs "$img" xattr /plain user.capability -o "$SANDBOX/dest" >"$SANDBOX/out" 2>"$SANDBOX/err"
check "stream -o succeeds" test $? -eq 0
check "stream -o writes the stream bytes" cmp -s "$SANDBOX/seed" "$SANDBOX/dest"
check "stream -o emits no stdout" test ! -s "$SANDBOX/out"
check "stream -o leaves no partial file" test ! -e "$SANDBOX/dest.partial"
fs.ntfs "$img" xattr /plain user.absent >"$SANDBOX/out" 2>"$SANDBOX/err"
check "missing user.* xattr fails" test $? -eq 1
jq_check "missing user.* xattr is not found, with no not_found kind" \
    '.code == 1 and .kind == null and (.error|contains("not found"))' "$SANDBOX/err"
check "all stream reads preserve the image" cmp -s "$img" "$SANDBOX/stream-before.img"
finish
