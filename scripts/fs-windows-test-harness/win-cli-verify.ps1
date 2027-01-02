# win-cli-verify.ps1 -- does WINDOWS read back what fs.ntfs wrote?
#
# The oracle for `fs.ntfs write`, `mkdir`, `mv`, `ln` and `set label`: mounts the .img
# (re-using a prior op's .vhd if `keep_image=true` was set on the prior
# step) and checks the manifest a scripts/cli-oracle.sh step wrote
# beside it, line by line, through ntfs.sys:
#
#   file<TAB>/path<TAB>size<TAB>sha256   Get-FileHash -Algorithm SHA256, and the length
#   copy-out<TAB>/path<TAB>size<TAB>sha256
#                                        Windows copies the file off the volume with
#                                        Copy-Item, and the copy has the length and
#                                        SHA-256 (fs.ntfs import, #1079)
#   truncate<TAB>/path<TAB>old<TAB>size<TAB>intermediate
#                                        Windows creates old bytes of Z, repeats the
#                                        SetLength sequence and compares every byte
#                                        by SHA-256, including every grown zero tail
#   dir<TAB>/path                        a directory exists there
#   label<TAB>text                       Get-Volume's FileSystemLabel
#   name<TAB>/path                       the parent lists exactly one entry Windows
#                                        takes for the last name, and it is spelled
#                                        exactly so, case included (fs.ntfs mv)
#   absent<TAB>/path                     nothing is there (fs.ntfs mv's old name)
#   links<TAB>/path<TAB>/path...         `fsutil hardlink list` on the first lists
#                                        exactly these names, case included (fs.ntfs ln)
#   symlink<TAB>/path<TAB>text<TAB>size<TAB>sha256
#                                        a symbolic link whose target Windows reads
#                                        as text, `/` given as `\`, and through which
#                                        it reads size bytes of that SHA-256 (fs.ntfs ln -s)
#   listed<TAB>/path<TAB>reparse|plain   the parent's directory listing, whose
#                                        attributes Windows takes from the index entry
#                                        and not the file record, marks the entry a
#                                        reparse point, or not (rust-ntfs reparse, #1589)
#   refuse<TAB>/path                     Windows refuses to make the directory chain
#                                        /path, as fs.ntfs mkdir -p did: CreateDirectory
#                                        fails because something is in the way
#   objid<TAB>/path<TAB>hex              FSCTL_GET_OBJECT_ID returns these 16 bytes,
#                                        32 hexadecimal digits in on-disk order
#                                        (rust-ntfs objid)
#   times<TAB>/path<TAB>c<TAB>m<TAB>chg<TAB>a
#                                        FILE_BASIC_INFO through a handle opened only
#                                        for its attributes: creation, last write,
#                                        change and last access, each a FILETIME in
#                                        decimal (rust-ntfs times)
#   acl<TAB>/path<TAB>/other             Windows returns the same descriptor, as SDDL,
#                                        for both: /path was pointed at /other's
#                                        security id (rust-ntfs security-id). It is
#                                        read with GetFileSecurityW, not Get-Acl:
#                                        Get-Acl rewrote a directory's descriptor on
#                                        a file and a file's on a directory, so one
#                                        security id read differently on each
#   descriptor<TAB>/path<TAB>hex          Windows' GetFileSecurityW for /path reads the
#                                        same SDDL as the edited self-relative
#                                        descriptor hex the host planned: the owner,
#                                        group, DACL's ACEs and protection flag
#                                        (descriptor_edit::plan_io/write_io, #1586)
#
# Args:
#   -ImagePath  Path on the VM to the .img file.
#   -Manifest   Path on the VM to the manifest (UTF-8, tab-separated).
#   -KeepImage  `true` to leave .img + .vhd for a follow-on op. Default `false`.
#   -Diag       Directory for cli-verify.txt (one line per check).
#
# Exit code:
#   0 when every line of the manifest holds on Windows
#   1 when any does not, or the manifest is empty

param(
    [Parameter(Mandatory=$true)] [string]$ImagePath,
    [Parameter(Mandatory=$true)] [string]$Manifest,
    [Parameter(Mandatory=$true)] [string]$Diag,
    [string]$KeepImage = 'false'
)

$ErrorActionPreference = 'Stop'

. "$PSScriptRoot\_lib.ps1"

$KeepImageBool = $false
if ($KeepImage -and $KeepImage.Trim() -ne '') {
    if ($KeepImage -match '^(?i:true|1|yes)$') { $KeepImageBool = $true }
}

New-Item -ItemType Directory -Path $Diag -Force | Out-Null

$lines = @(Get-Content -LiteralPath $Manifest -Encoding UTF8 | Where-Object { $_ -ne '' })
if ($lines.Count -eq 0) {
    [Console]::Error.WriteLine("win-cli-verify: $Manifest is empty")
    exit 1
}

# Object IDs and the four times are read through a handle, not a directory
# listing: a listing reports the times duplicated into the parent's index,
# which Windows refreshes lazily, while a handle reports the file's own
# $STANDARD_INFORMATION. The handle asks only for FILE_READ_ATTRIBUTES, so
# opening it does not touch the last access time it is reading.
# https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_basic_info
# https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_get_object_id
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class CliVerifyHandle {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string path, uint access, uint share,
        IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int kind,
        [Out] byte[] info, uint size);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle handle, uint code, IntPtr input,
        uint inputSize, [Out] byte[] output, uint outputSize, out uint returned, IntPtr overlapped);

    // FILE_READ_ATTRIBUTES, every share mode, OPEN_EXISTING, and
    // FILE_FLAG_BACKUP_SEMANTICS so a directory opens too.
    static SafeFileHandle Open(string path) {
        var h = CreateFileW(path, 0x80, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero);
        if (h.IsInvalid) {
            var error = Marshal.GetLastWin32Error();
            throw new Win32Exception(error, path + ": CreateFileW, Win32 " + error);
        }
        return h;
    }

    // Creation, last write, change, last access: FILE_BASIC_INFO holds them
    // as creation, last access, last write, change.
    public static long[] Times(string path) {
        var info = new byte[40];
        using (var h = Open(path)) {
            if (!GetFileInformationByHandleEx(h, 0, info, 40))
                throw new Win32Exception(Marshal.GetLastWin32Error(), path + ": FileBasicInfo");
        }
        return new long[] {
            BitConverter.ToInt64(info, 0), BitConverter.ToInt64(info, 16),
            BitConverter.ToInt64(info, 24), BitConverter.ToInt64(info, 8) };
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool GetFileSecurityW(string path, uint info, [Out] byte[] descriptor,
        uint size, out uint needed);

    // The owner, group and DACL (OWNER_, GROUP_ and DACL_SECURITY_INFORMATION)
    // of the descriptor the volume holds for path, self-relative, as the file
    // system returns it: nothing is merged, reordered or marked inherited for
    // the kind of object it is on.
    // https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-getfilesecurityw
    public static byte[] Descriptor(string path) {
        uint needed;
        GetFileSecurityW(path, 7, null, 0, out needed);
        if (needed == 0)
            throw new Win32Exception(Marshal.GetLastWin32Error(), path + ": GetFileSecurityW");
        var descriptor = new byte[needed];
        if (!GetFileSecurityW(path, 7, descriptor, needed, out needed))
            throw new Win32Exception(Marshal.GetLastWin32Error(), path + ": GetFileSecurityW");
        return descriptor;
    }

    // The first 16 bytes of FILE_OBJECTID_BUFFER, as lower-case hex.
    public static string ObjectId(string path) {
        var buffer = new byte[64];
        uint returned;
        using (var h = Open(path)) {
            if (!DeviceIoControl(h, 0x0009009C, IntPtr.Zero, 0, buffer, 64, out returned, IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error(), path + ": FSCTL_GET_OBJECT_ID");
        }
        return BitConverter.ToString(buffer, 0, 16).Replace("-", "").ToLowerInvariant();
    }
}
'@

# Reading files for their SHA-256 (or copying them off the volume) updates
# their last access times; Windows flushes that delayed update after an hour,
# writing the $FILE_NAME read time into the parent's index entries. The
# untouched capture keeps the captured read time, so the stopped-replay index
# comparison and the times checks would see Windows' own reads instead of its
# restart. Disable last-access updates before the volume is mounted, just as
# the FILE_READ_ATTRIBUTES handles above avoid touching them.
$behavior = (& fsutil behavior set disablelastaccess 1 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0) {
    throw "fsutil behavior set disablelastaccess 1 failed exit=$LASTEXITCODE`: $behavior"
}

$Vhd = Get-VhdPathFor -ImagePath $ImagePath

$opFailed = $false
try {
    $state = Initialize-VhdFromImg -ImagePath $ImagePath -Diag $Diag -Disposable:(-not $KeepImageBool)
    $letter = Mount-VhdAndGetLetter -Vhd $state.Vhd

    $report = @()
    $failures = 0
    foreach ($line in $lines) {
        $f = $line -split "`t"
        switch ($f[0]) {
            'file' {
                $target = "${letter}:" + ($f[1] -replace '/', '\')
                if (-not (Test-Path -LiteralPath $target -PathType Leaf)) {
                    $report += "FAIL file $($f[1]): not found"
                    $failures++
                    continue
                }
                $length = (Get-Item -LiteralPath $target -Force).Length
                $hash = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant()
                if ($length -ne [int64]$f[2] -or $hash -ne $f[3]) {
                    $report += "FAIL file $($f[1]): $length bytes, sha256 $hash; fs.ntfs wrote $($f[2]) bytes, sha256 $($f[3])"
                    $failures++
                } else {
                    $report += "ok   file $($f[1]) ($length bytes)"
                }
            }
            'copy-out' {
                $target = "${letter}:" + ($f[1] -replace '/', '\')
                $copy = Join-Path $Diag 'copy-out.bin'
                try {
                    Copy-Item -LiteralPath $target -Destination $copy -Force
                    $length = (Get-Item -LiteralPath $copy).Length
                    $hash = (Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash.ToLowerInvariant()
                    if ($length -ne [int64]$f[2] -or $hash -ne $f[3]) {
                        $report += "FAIL copy-out $($f[1]): the copy is $length bytes, sha256 $hash; fs.ntfs wrote $($f[2]) bytes, sha256 $($f[3])"
                        $failures++
                    } else {
                        $report += "ok   copy-out $($f[1]) ($length bytes)"
                    }
                } catch {
                    $report += "FAIL copy-out $($f[1]): Windows could not copy it off the volume: $($_.Exception.Message)"
                    $failures++
                } finally {
                    if (Test-Path -LiteralPath $copy) { Remove-Item -LiteralPath $copy -Force }
                }
            }
            'write-at' {
                $target = "${letter}:" + ($f[1] -replace '/', '\')
                $reference = Join-Path $Diag 'write-at-windows-reference.bin'
                $bytes = New-Object byte[] ([int]$f[2])
                for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = 90 }
                [System.IO.File]::WriteAllBytes($reference, $bytes)
                $patch = New-Object byte[] ([int]$f[4])
                for ($i = 0; $i -lt $patch.Length; $i++) { $patch[$i] = 81 }
                $stream = [System.IO.File]::OpenWrite($reference)
                try {
                    $stream.Position = [int64]$f[3]
                    $stream.Write($patch, 0, $patch.Length)
                } finally { $stream.Dispose() }
                $want = (Get-FileHash -LiteralPath $reference -Algorithm SHA256).Hash
                $got = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash
                $length = (Get-Item -LiteralPath $target -Force).Length
                $size = (Get-Item -LiteralPath $reference).Length
                if ($length -ne $size -or $got -ne $want) {
                    $report += "FAIL write-at $($f[1]): $length bytes, SHA256 $got; Windows gives $size bytes, SHA256 $want"
                    $failures++
                } else {
                    $report += "ok   write-at $($f[1]): length and content match Windows positioned Write"
                }
            }
            'truncate' {
                $target = "${letter}:" + ($f[1] -replace '/', '\')
                $reference = Join-Path $Diag 'truncate-windows-reference.bin'
                $bytes = New-Object byte[] ([int]$f[2])
                for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = 90 }
                [System.IO.File]::WriteAllBytes($reference, $bytes)
                $stream = [System.IO.File]::OpenWrite($reference)
                try {
                    if ($f.Count -gt 4 -and $f[4] -ne '') { $stream.SetLength([int64]$f[4]) }
                    $stream.SetLength([int64]$f[3])
                } finally { $stream.Dispose() }
                $want = (Get-FileHash -LiteralPath $reference -Algorithm SHA256).Hash
                $got = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash
                $length = (Get-Item -LiteralPath $target -Force).Length
                if ($length -ne [int64]$f[3] -or $got -ne $want) {
                    $report += "FAIL truncate $($f[1]): $length bytes, SHA256 $got; Windows SetLength gives $($f[3]) bytes, SHA256 $want"
                    $failures++
                } else {
                    $report += "ok   truncate $($f[1]): length and content match Windows SetLength"
                }
            }
            'dir' {
                $target = "${letter}:" + ($f[1] -replace '/', '\')
                if (Test-Path -LiteralPath $target -PathType Container) {
                    $report += "ok   dir  $($f[1])"
                } else {
                    $report += "FAIL dir  $($f[1]): not a directory on Windows"
                    $failures++
                }
            }
            'name' {
                $slash = $f[1].LastIndexOf('/')
                $leaf = $f[1].Substring($slash + 1)
                $parent = "${letter}:" + ($f[1].Substring(0, $slash) -replace '/', '\') + '\'
                $found = @(Get-ChildItem -LiteralPath $parent -Force | Where-Object { $_.Name -ieq $leaf } | ForEach-Object { $_.Name })
                if ($found.Count -eq 1 -and $found[0] -ceq $leaf) {
                    $report += "ok   name $($f[1])"
                } else {
                    $report += "FAIL name $($f[1]): Windows lists '$($found -join "', '")'"
                    $failures++
                }
            }
            'absent' {
                $target = "${letter}:" + ($f[1] -replace '/', '\')
                if (Test-Path -LiteralPath $target) {
                    $report += "FAIL absent $($f[1]): still there on Windows"
                    $failures++
                } else {
                    $report += "ok   absent $($f[1])"
                }
            }
            'links' {
                # fsutil prints each name from the volume's root, without
                # the drive letter, one per line.
                $target = "${letter}:" + ($f[1] -replace '/', '\')
                $want = @($f[1..($f.Count - 1)] | ForEach-Object { $_ -replace '/', '\' } | Sort-Object)
                $got = @(& fsutil hardlink list $target | Where-Object { $_.Trim() -ne '' } | ForEach-Object { $_.Trim() } | Sort-Object)
                if ($LASTEXITCODE -eq 0 -and ($got -join '|') -ceq ($want -join '|')) {
                    $report += "ok   links $($f[1]) ($($got.Count) names)"
                } else {
                    $report += "FAIL links $($f[1]): fsutil (exit $LASTEXITCODE) lists '$($got -join "', '")'; fs.ntfs made '$($want -join "', '")'"
                    $failures++
                }
            }
            'symlink' {
                $target = "${letter}:" + ($f[1] -replace '/', '\')
                $want = $f[2] -replace '/', '\'
                $item = Get-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue
                $linkTarget = if ($item) { "$($item.Target)" } else { '' }
                if (-not $item -or $item.LinkType -ne 'SymbolicLink' -or $linkTarget -cne $want) {
                    $report += "FAIL symlink $($f[1]): Windows reads a '$($item.LinkType)' to '$linkTarget'; fs.ntfs made a symbolic link to '$want'"
                    $failures++
                    continue
                }
                # Opening the link follows it: these are the target's bytes.
                try {
                    $stream = [System.IO.File]::OpenRead($target)
                    try { $length = $stream.Length } finally { $stream.Dispose() }
                    $hash = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant()
                } catch {
                    $report += "FAIL symlink $($f[1]) -> ${want}: Windows cannot follow it: $($_.Exception.Message)"
                    $failures++
                    continue
                }
                if ($length -ne [int64]$f[3] -or $hash -ne $f[4]) {
                    $report += "FAIL symlink $($f[1]) -> ${want}: $length bytes, sha256 $hash; its target holds $($f[3]) bytes, sha256 $($f[4])"
                    $failures++
                } else {
                    $report += "ok   symlink $($f[1]) -> $want ($length bytes)"
                }
            }
            'refuse' {
                # Directory.CreateDirectory makes every missing directory on
                # the way, as mkdir -p does. A file on the way or at the path
                # fails it with ERROR_ALREADY_EXISTS (183); ERROR_PATH_NOT_FOUND
                # (3) and ERROR_DIRECTORY (267) say the same of a path below a
                # file. Any other failure is not this refusal, so it fails.
                $target = "${letter}:" + ($f[1] -replace '/', '\')
                $code = $null
                $why = ''
                try {
                    [System.IO.Directory]::CreateDirectory($target) | Out-Null
                } catch {
                    $e = $_.Exception
                    while ($e -is [System.Management.Automation.MethodInvocationException] -and $e.InnerException) { $e = $e.InnerException }
                    $code = $e.HResult -band 0xFFFF
                    $why = "$($e.GetType().Name): $($e.Message)"
                }
                if ($null -eq $code) {
                    $report += "FAIL refuse $($f[1]): Windows made the chain fs.ntfs refused"
                    $failures++
                } elseif ($e -is [System.IO.IOException] -and (@(183, 3, 267) -contains $code)) {
                    $report += "ok   refuse $($f[1]) (Win32 error $code)"
                } else {
                    $report += "FAIL refuse $($f[1]): Windows failed for another reason, Win32 error ${code}: $why"
                    $failures++
                }
            }
            'listed' {
                # Get-ChildItem enumerates the parent: each entry's attributes
                # come from the directory index entry, which keeps its own copy
                # of the reparse bit, so a stale entry reads wrong here even
                # when the file record is right.
                $slash = $f[1].LastIndexOf('/')
                $leaf = $f[1].Substring($slash + 1)
                $parent = "${letter}:" + ($f[1].Substring(0, $slash) -replace '/', '\') + '\'
                $entry = @(Get-ChildItem -LiteralPath $parent -Force | Where-Object { $_.Name -ceq $leaf })
                if ($entry.Count -ne 1) {
                    $report += "FAIL listed $($f[1]): the listing holds $($entry.Count) entries of that name"
                    $failures++
                    continue
                }
                $isReparse = [bool]($entry[0].Attributes -band [System.IO.FileAttributes]::ReparsePoint)
                $want = $f[2] -eq 'reparse'
                if ($isReparse -ne $want) {
                    $report += "FAIL listed $($f[1]): the directory entry's attributes are $($entry[0].Attributes); fs.ntfs left it $($f[2])"
                    $failures++
                } else {
                    $report += "ok   listed $($f[1]) ($($f[2]))"
                }
            }
            'objid' {
                $target = "${letter}:" + ($f[1] -replace '/', '\')
                try {
                    $got = [CliVerifyHandle]::ObjectId($target)
                } catch {
                    $report += "FAIL objid $($f[1]): Windows reads no object id: $($_.Exception.Message)"
                    $failures++
                    continue
                }
                if ($got -ceq $f[2]) {
                    $report += "ok   objid $($f[1]) $got"
                } else {
                    $report += "FAIL objid $($f[1]): Windows reads $got; rust-ntfs objid wrote $($f[2])"
                    $failures++
                }
            }
            'times' {
                $target = "${letter}:" + ($f[1] -replace '/', '\')
                try {
                    $got = [CliVerifyHandle]::Times($target)
                } catch {
                    $report += "FAIL times $($f[1]): Windows cannot read them: $($_.Exception.Message)"
                    $failures++
                    continue
                }
                $want = @($f[2..5] | ForEach-Object { [int64]$_ })
                if (($got -join ' ') -ceq ($want -join ' ')) {
                    $report += "ok   times $($f[1]) $($got -join ' ')"
                } else {
                    $report += "FAIL times $($f[1]): Windows reads creation, write, change, access $($got -join ' '); rust-ntfs times wrote $($want -join ' ')"
                    $failures++
                }
            }
            'acl' {
                $target = "${letter}:" + ($f[1] -replace '/', '\')
                $other = "${letter}:" + ($f[2] -replace '/', '\')
                # RawSecurityDescriptor keeps the ACEs as they are; Get-Acl's
                # object for a file or a directory does not.
                $sections = [System.Security.AccessControl.AccessControlSections]'Owner, Group, Access'
                try {
                    $got = [System.Security.AccessControl.RawSecurityDescriptor]::new(
                        [CliVerifyHandle]::Descriptor($target), 0).GetSddlForm($sections)
                    $want = [System.Security.AccessControl.RawSecurityDescriptor]::new(
                        [CliVerifyHandle]::Descriptor($other), 0).GetSddlForm($sections)
                } catch {
                    $report += "FAIL acl $($f[1]): Windows cannot read the descriptor: $($_.Exception.Message)"
                    $failures++
                    continue
                }
                if ($got -and $got -ceq $want) {
                    $report += "ok   acl $($f[1]) reads $($f[2])'s descriptor $got"
                } else {
                    $report += "FAIL acl $($f[1]): Windows reads '$got'; $($f[2]) reads '$want'"
                    $failures++
                }
            }
            'descriptor' {
                $target = "${letter}:" + ($f[1] -replace '/', '\')
                try {
                    $actual = [CliVerifyHandle]::Descriptor($target)
                    if ($f[2].Length -eq 0 -or $f[2].Length % 2 -ne 0 -or $f[2] -notmatch '^[0-9a-fA-F]+$') {
                        throw "the manifest descriptor is not even hexadecimal"
                    }
                    $expected = New-Object byte[] ($f[2].Length / 2)
                    for ($i = 0; $i -lt $expected.Length; $i++) {
                        $expected[$i] = [Convert]::ToByte($f[2].Substring(2 * $i, 2), 16)
                    }
                    $sections = [System.Security.AccessControl.AccessControlSections]'Owner, Group, Access'
                    $got = [System.Security.AccessControl.RawSecurityDescriptor]::new($actual, 0).GetSddlForm($sections)
                    $want = [System.Security.AccessControl.RawSecurityDescriptor]::new($expected, 0).GetSddlForm($sections)
                } catch {
                    $report += "FAIL descriptor $($f[1]): Windows cannot read it: $($_.Exception.Message)"
                    $failures++
                    continue
                }
                if ($got -and $got -ceq $want) {
                    $report += "ok   descriptor $($f[1]) reads $got"
                } else {
                    $report += "FAIL descriptor $($f[1]): Windows reads '$got' through GetFileSecurityW; the edited descriptor is '$want'"
                    $failures++
                }
            }
            'label' {
                $label = (Get-Volume -DriveLetter $letter).FileSystemLabel
                if ($label -ceq $f[1]) {
                    $report += "ok   label '$label'"
                } else {
                    $report += "FAIL label: Windows reads '$label', fs.ntfs set '$($f[1])'"
                    $failures++
                }
            }
            default {
                $report += "FAIL manifest line not understood: $line"
                $failures++
            }
        }
    }
    ($report -join "`r`n") | Out-File "$Diag\cli-verify.txt" -Encoding UTF8
    $report | Where-Object { $_ -like 'FAIL*' } | ForEach-Object { [Console]::Error.WriteLine("win-cli-verify: $_") }
    if ($failures -gt 0) { $opFailed = $true; exit 1 }
    Write-Host "win-cli-verify: $($lines.Count) manifest lines hold on Windows"
    exit 0
} catch {
    $opFailed = $true
    throw
} finally {
    Dismount-VhdAndCleanup -OperationFailed $opFailed -Vhd $Vhd -ImagePath $ImagePath -KeepImage $KeepImageBool
}
