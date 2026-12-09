# scripts/v2/_lib.ps1 -- shared helpers for v2 win-side op scripts.
#
# Dot-source this from win-chkdsk.ps1, win-enumerate.ps1 and any future
# win-* helper. Functions are deliberately small and stateless: each
# returns the bits the caller needs, and the caller controls the
# try/finally lifecycle.
#
# Two execution shapes share these helpers:
#   - "first op for a scenario": .img is on the VM (shipped), no .vhd
#     yet. Init-VhdFromImg creates the wrapper + streams the .img bytes
#     into the partition, leaves the volume ready to mount.
#   - "follow-on op": .vhd already exists on disk from a prior op (the
#     prior op was invoked with KeepImage=true). Init-VhdFromImg sees
#     the existing .vhd and skips the create+stream phase.
#
# Mount-VhdAndGetLetter does the dismount/remount + letter detection
# dance that ntfs.sys requires after a fresh raw write — used by
# every op after the volume's bytes are in place.

# rust-img-vhd is on the PATH via setup-windows-vm.ps1 (cargo install
# --bin rust-img-vhd puts it in ~/.cargo/bin which rustup adds to PATH).
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"

# ── Drive-letter mutex ────────────────────────────────────────────────────────
# Serialises the "snapshot lettersBefore → Mount-DiskImage → detect new letter"
# sequence in Mount-VhdAndGetLetter. Without this, two concurrent op scripts
# can both capture the same lettersBefore set and then both claim the same
# newly-assigned letter as "theirs", causing Format-Volume / chkdsk / etc. to
# target the wrong drive letter or fail with "No MSFT_Volume objects found".
#
# FileMode.CreateNew is atomic on Windows NTFS — exactly one caller wins the
# race to create the file; all others get IOException and retry.

$script:DriveLockPath = "$env:TEMP\vhd-drive-lock"

function Acquire-DriveLock {
    $deadline = [DateTime]::UtcNow.AddSeconds(180)
    while ($true) {
        # Reclaim stale lock left by a crashed process (older than 180 s).
        # Wrap Get-Item in try/catch: with FileShare.None another thread
        # holds the file open exclusively during its CreateNew→Close window
        # and Get-Item raises UnauthorizedAccessException under Stop pref.
        # If we can't read the age the lock is clearly not stale — skip.
        if (Test-Path $script:DriveLockPath) {
            try {
                $age = ([DateTime]::UtcNow - (Get-Item $script:DriveLockPath).LastWriteTimeUtc).TotalSeconds
                if ($age -gt 180) {
                    Remove-Item -LiteralPath $script:DriveLockPath -Force -EA SilentlyContinue
                }
            } catch {
                # Lock held exclusively — not stale; fall through to retry.
            }
        }
        try {
            $fs = [System.IO.File]::Open(
                $script:DriveLockPath,
                [System.IO.FileMode]::CreateNew,
                [System.IO.FileAccess]::Write,
                [System.IO.FileShare]::None)
            $fs.Close()
            return
        } catch [System.IO.IOException] {
            if ([DateTime]::UtcNow -ge $deadline) {
                throw "Acquire-DriveLock: timed out after 180s waiting for $($script:DriveLockPath)"
            }
            Start-Sleep -Milliseconds 250
        }
    }
}

function Release-DriveLock {
    Remove-Item -LiteralPath $script:DriveLockPath -Force -EA SilentlyContinue
}

function Get-VhdPathFor {
    param([Parameter(Mandatory=$true)] [string]$ImagePath)
    return [System.IO.Path]::ChangeExtension($ImagePath, ".vhd")
}

# The exit code of a finished `Start-Process -PassThru` process. Windows
# PowerShell 5.1 leaves it empty unless the caller read the process's Handle
# while it ran, so each caller does that right after the start. An empty code
# says nothing about success: it is an error, never a zero.
function Get-FinishedExitCode($Process, [string]$What) {
    $Process.WaitForExit()
    $code = $Process.ExitCode
    if ($null -eq $code) { throw "$What finished, but its exit code is missing" }
    [int]$code
}

# Detach a scratch VHD with diskpart, run as its own process with its own
# deadline, its output kept in a file and its duration logged. The detach
# outlasted a 30 s cleanup deadline on a different fixture in each of runs
# 38874733868, 38897625186, 38904454140 (Dismount-DiskImage) and 38906122818
# (diskpart run inline), so a stall now reports what diskpart printed and
# how long it had run.
function Dismount-ScratchVhd {
    param([Parameter(Mandatory=$true)] [string]$Vhd, [int]$TimeoutSeconds = 120)
    $tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [System.IO.Path]::GetTempPath() }
    $stem = Join-Path $tempRoot ("detach-" + [guid]::NewGuid())
    Set-Content -LiteralPath "$stem.txt" -Encoding ascii -Value @(
        "select vdisk file=`"$Vhd`"", 'detach vdisk')
    try {
        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        $p = Start-Process -FilePath "$env:SystemRoot\System32\diskpart.exe" `
            -ArgumentList '/s', "`"$stem.txt`"" -NoNewWindow -PassThru `
            -RedirectStandardOutput "$stem.out" -RedirectStandardError "$stem.err"
        # Keeps the exit code: see Get-FinishedExitCode.
        $null = $p.Handle
        if (-not $p.WaitForExit($TimeoutSeconds * 1000)) {
            $p.Kill()
            $null = $p.WaitForExit(5000)
            throw ("diskpart detach vdisk did not exit within $TimeoutSeconds s: " +
                (Get-Content -Raw -LiteralPath "$stem.out" -ErrorAction SilentlyContinue))
        }
        $code = Get-FinishedExitCode $p 'diskpart detach vdisk'
        $out = Get-Content -Raw -LiteralPath "$stem.out" -ErrorAction SilentlyContinue
        Write-Host ("diskpart detach exited {0} after {1} ms" -f $code, [int]$watch.Elapsed.TotalMilliseconds)
        if ($code -ne 0) { throw "diskpart detach vdisk exited ${code}: $out" }
    } finally {
        Remove-Item -LiteralPath "$stem.txt", "$stem.out", "$stem.err" -Force -ErrorAction SilentlyContinue
    }
}

# What the detach process runs. The disk must be attached before and
# detached after: a detach that ended without reporting success leaves no
# proof that the volume was flushed. The queries run here too, so the limit
# covers them. Errors go straight to stderr as plain text.
function Get-VhdDetachCommand([string]$Vhd) {
    $quoted = "'" + $Vhd.Replace("'", "''") + "'"
    @"
`$ErrorActionPreference = 'Stop'
`$ProgressPreference = 'SilentlyContinue'
try {
    if (-not (Get-DiskImage -ImagePath $quoted).Attached) { throw 'the VHD is no longer attached' }
    Dismount-DiskImage -ImagePath $quoted | Out-Null
    if ((Get-DiskImage -ImagePath $quoted).Attached) { throw 'the VHD is still attached' }
    exit 0
} catch { [Console]::Error.WriteLine([string]`$_); exit 1 }
"@
}

# Stalled detaches that ended by themselves took 181 to 183 s (jobs
# 143375676487, 143549408042, 143858243242, 144384145604), so the first
# limit is above that: a slow detach still passes, a stuck one does not.
$script:VhdDetachTimeoutSeconds = 240
$script:VhdDetachRetrySeconds = 60
# Cleanup's own detach, whose disk nobody reads: one short try.
$script:VhdDetachCleanupSeconds = 30

# Detach a VHD with Dismount-DiskImage, in its own process: stopping a
# PowerShell pipeline does not interrupt a storage call stuck in Windows,
# but the caller can always stop waiting for a process. A detach that does
# not finish is tried once more. One that fails is not: its error is the
# answer. Returns only when a detach reported success. One that ran out of
# time is a TimeoutException, so a caller can tell it is not worth repeating.
function Dismount-VhdWithLimit {
    param(
        [Parameter(Mandatory=$true)] [string]$Vhd,
        [Parameter(Mandatory=$true)] [string]$Phase,
        [int[]]$Limits = @($script:VhdDetachTimeoutSeconds, $script:VhdDetachRetrySeconds)
    )
    $exe = Join-Path $PSHOME $(if ($PSVersionTable.PSEdition -eq 'Core') { 'pwsh' } else { 'powershell' })
    if ([System.IO.Path]::DirectorySeparatorChar -eq '\') { $exe += '.exe' }
    $encoded = [Convert]::ToBase64String(
        [System.Text.Encoding]::Unicode.GetBytes((Get-VhdDetachCommand $Vhd)))
    for ($attempt = 1; $attempt -le $Limits.Count; $attempt++) {
        $limit = $Limits[$attempt - 1]
        $stem = Join-Path ([System.IO.Path]::GetTempPath()) ("detach-" + [guid]::NewGuid())
        try {
            $watch = [System.Diagnostics.Stopwatch]::StartNew()
            $p = Start-Process -FilePath $exe -NoNewWindow -PassThru `
                -ArgumentList '-NoProfile', '-NonInteractive', '-EncodedCommand', $encoded `
                -RedirectStandardOutput "$stem.out" -RedirectStandardError "$stem.err"
            # Keeps the exit code: see Get-FinishedExitCode.
            $null = $p.Handle
            if ($p.WaitForExit($limit * 1000)) {
                $code = Get-FinishedExitCode $p "${Phase}: detach attempt $attempt of $Vhd"
                if ($code -eq 0) {
                    Write-Host ("{0}: detach attempt {1} finished after {2} ms" -f `
                        $Phase, $attempt, [int]$watch.Elapsed.TotalMilliseconds)
                    return
                }
                $detail = "$(Get-Content -Raw -LiteralPath "$stem.err" -ErrorAction SilentlyContinue)".Trim()
                throw "${Phase}: detach attempt $attempt of $Vhd exited ${code}: $detail"
            }
            Write-Warning "${Phase}: detach attempt $attempt of $Vhd did not finish within $limit s"
            try { $p.Kill() } catch { }
            if (-not $p.WaitForExit(5000)) {
                throw [System.TimeoutException]::new("${Phase}: detach attempt $attempt of $Vhd did not finish within $limit s and its process could not be stopped")
            }
        } finally {
            Remove-Item -LiteralPath "$stem.out", "$stem.err" -Force -ErrorAction SilentlyContinue
        }
    }
    throw [System.TimeoutException]::new("${Phase}: detach of $Vhd did not finish within $($Limits -join ' s, then ') s; the disk is not read")
}

function Test-VhdAttached([string]$Vhd) {
    $image = Get-DiskImage -ImagePath $Vhd -ErrorAction Stop
    if ($image.Attached -isnot [bool]) { throw "Cannot determine VHD attachment state: $Vhd" }
    $image.Attached
}

function Assert-VhdDetached([string]$Vhd) {
    if (Test-VhdAttached $Vhd) { throw "Disposable VHD remains attached: $Vhd" }
}

function Remove-DisposableVhd([string]$Vhd) {
    if (-not (Test-Path -LiteralPath $Vhd)) { return }
    if (Test-VhdAttached $Vhd) { Dismount-ScratchVhd -Vhd $Vhd -TimeoutSeconds 120 }
    Assert-VhdDetached $Vhd
    Remove-Item -LiteralPath $Vhd -Force -ErrorAction Stop
    if (Test-Path -LiteralPath $Vhd) { throw "Disposable VHD was not deleted: $Vhd" }
}

# Use the CLI's binary pipes directly, since PowerShell 5.1 pipelines
# transcode native output. The dynamic VHD is an ordinary file with
# omitted blocks represented by its internal allocation table.
$script:SlateVhdBlockSize = 2MB

function Start-SlateVhdIo([string]$Vhd, [string]$Operation, [long]$Offset, [long]$Length) {
    $tool = Get-Command rust-img-vhd -CommandType Application -ErrorAction Stop | Select-Object -First 1
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $tool.Source
    $info.Arguments = "img `"$Vhd`" $Operation --offset $Offset"
    if ($Operation -eq 'read') { $info.Arguments += " --length $Length" }
    $info.UseShellExecute = $false
    $info.RedirectStandardInput = $Operation -eq 'write'
    $info.RedirectStandardOutput = $true
    # Windows PowerShell opens the child's stdin with the console's encoding and
    # sends that encoding's byte order mark at once, even when only BaseStream is
    # used. A UTF-8 console would put three bytes before the image's own.
    $inputEncoding = [Console]::InputEncoding
    try {
        if ($inputEncoding.GetPreamble().Length) {
            [Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
        }
        [Diagnostics.Process]::Start($info)
    } finally {
        if ($inputEncoding.GetPreamble().Length) { [Console]::InputEncoding = $inputEncoding }
    }
}

function Write-DynamicVhdPartition {
    param([string]$ImagePath, [string]$Vhd, [long]$Offset)

    . "$PSScriptRoot/slate-blocks.ps1"
    Initialize-SlateBlockReader
    $source = [IO.File]::OpenRead($ImagePath)
    try {
        $buffer = [byte[]]::new($script:SlateVhdBlockSize)
        $position = $Offset
        [long]$written = 0
        while ($true) {
            # Split at virtual block boundaries even when the GPT partition
            # starts in the middle of a block. Skip only all-zero slices of
            # this freshly made blank partition.
            $limit = $buffer.Length - ($position % $buffer.Length)
            $count = [SlateBlockReader]::Read($source, $buffer, $limit)
            if ($count -eq 0) { break }
            if ([SlateBlockReader]::HasData($buffer, $count)) {
                $process = Start-SlateVhdIo -Vhd $Vhd -Operation write -Offset $position
                try {
                    $inputPipe = $process.StandardInput.BaseStream
                    try { $inputPipe.Write($buffer, 0, $count) } finally { $inputPipe.Dispose() }
                    # The CLI syncs its writes before returning the receipt.
                    $receipt = $process.StandardOutput.ReadToEnd()
                    $process.WaitForExit()
                    if ($process.ExitCode -ne 0 -or ($receipt | ConvertFrom-Json).bytes -ne $count) {
                        throw "rust-img-vhd write failed at $position in ${Vhd}: exit $($process.ExitCode), $receipt"
                    }
                } finally { $process.Dispose() }
                $written += $count
            }
            $position += $count
        }
        Write-Host "VHD partition stream: $written bytes sent for $($position - $Offset) logical bytes ($Vhd)"
    } finally { $source.Dispose() }
}

function Get-SlateStreamHash {
    param([IO.Stream]$Stream, [long]$Length, [string]$Description)

    $hash = [Security.Cryptography.IncrementalHash]::CreateHash(
        [Security.Cryptography.HashAlgorithmName]::SHA256)
    try {
        $buffer = [byte[]]::new(1MB)
        $remaining = $Length
        while ($remaining -gt 0) {
            $count = $Stream.Read($buffer, 0, [int][Math]::Min($buffer.Length, $remaining))
            if ($count -eq 0) { throw "SHA-256: short read from $Description" }
            $hash.AppendData($buffer, 0, $count)
            $remaining -= $count
        }
        [BitConverter]::ToString($hash.GetHashAndReset()).Replace('-', '')
    } finally { $hash.Dispose() }
}

function Get-DynamicVhdPartitionHash {
    param([string]$Vhd, [long]$Offset, [long]$Length)

    $process = Start-SlateVhdIo -Vhd $Vhd -Operation read -Offset $Offset -Length $Length
    $pipe = $process.StandardOutput.BaseStream
    try {
        $digest = Get-SlateStreamHash -Stream $pipe -Length $Length -Description $Vhd
        if ($pipe.ReadByte() -ne -1) { throw "rust-img-vhd read exceeded $Length bytes from $Vhd" }
        $process.WaitForExit()
        if ($process.ExitCode -ne 0) { throw "rust-img-vhd read exited $($process.ExitCode): $Vhd" }
        $digest
    } finally {
        $pipe.Dispose()
        $process.Dispose()
    }
}

# Block helpers shared by the copy into a wrapper and the copy back out.
function Add-VhdPartitionBlockType {
    if (-not ('VhdPartitionBlock' -as [type])) {
        Add-Type -TypeDefinition @'
using System.IO;

public static class VhdPartitionBlock
{
    // Streams may return short reads; a block is whole unless the end came.
    public static int Read(Stream source, byte[] buffer, int length)
    {
        int count = 0;
        while (count < length)
        {
            int read = source.Read(buffer, count, length - count);
            if (read == 0) break;
            count += read;
        }
        return count;
    }

    public static bool IsZero(byte[] buffer, int count)
    {
        for (int i = 0; i < count; i++)
            if (buffer[i] != 0) return false;
        return true;
    }
}
'@
    }
}

# Copy the .img to the partition at Offset, 1 MiB at a time. A block of
# zeros is written only where the destination does not already read as
# zeros: a new fixed VHD does, and most of each image is zeros. The
# destination is read rather than trusted, so it ends up byte for byte the
# image whatever it held before.
function Write-VhdPartitionFromImage {
    param([string]$ImagePath, [string]$Destination, [long]$Offset, [int]$SectorSize)

    Add-VhdPartitionBlockType
    $src = [System.IO.File]::Open($ImagePath, [System.IO.FileMode]::Open,
        [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        $dst = [System.IO.File]::Open($Destination, [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::ReadWrite)
        try {
            $buffer = New-Object byte[] 1MB
            $existing = New-Object byte[] 1MB
            $position = $Offset
            [long]$written = 0
            while (($count = [VhdPartitionBlock]::Read($src, $buffer, $buffer.Length)) -gt 0) {
                # Pad the last block with zeros to a whole sector.
                $aligned = [int][Math]::Ceiling($count / $SectorSize) * $SectorSize
                if ($aligned -gt $count) { [Array]::Clear($buffer, $count, $aligned - $count) }
                $write = $true
                if ([VhdPartitionBlock]::IsZero($buffer, $aligned)) {
                    $dst.Seek($position, [System.IO.SeekOrigin]::Begin) | Out-Null
                    $had = [VhdPartitionBlock]::Read($dst, $existing, $aligned)
                    $write = $had -ne $aligned -or -not [VhdPartitionBlock]::IsZero($existing, $aligned)
                }
                if ($write) {
                    $dst.Seek($position, [System.IO.SeekOrigin]::Begin) | Out-Null
                    $dst.Write($buffer, 0, $aligned)
                    $written += $aligned
                }
                $position += $aligned
            }
            $dst.Flush($true)
            Write-Host "VHD partition stream: wrote $written of $($position - $Offset) bytes"
        } finally { $dst.Close() }
    } finally { $src.Close() }
}

# Wrap an .img into a VHD, mount, GPT-init, partition, and stream
# the .img bytes into the partition's offset. Returns @{ Vhd; Disk; }
# (the caller passes Vhd through to Mount-VhdAndGetLetter and Disk
# isn't used after this — kept for diag/debugging).
#
# Idempotent: if the .vhd already exists on disk (because a prior op
# in the same scenario ran with KeepImage=true), the create+stream
# phase is skipped and we just return the existing Vhd path. The
# caller still needs to call Mount-VhdAndGetLetter to get a letter.
#
# `Disposable`: the caller deletes the .img and the .vhd when it is done
# (KeepImage false), so nothing is ever copied back out of the wrapper. The
# wrapper is then a dynamic VHD, which allocates only the blocks the image has
# data in; a fixed one is written in full before the image goes in. A kept
# wrapper stays fixed, because Sync-VhdToImg reads the partition straight out
# of the file.
function Initialize-VhdFromImg {
    param(
        [Parameter(Mandatory=$true)] [string]$ImagePath,
        [Parameter(Mandatory=$true)] [string]$Diag,
        [switch]$Disposable,
        [string]$ScratchVhd,
        [string]$ExpectedImageSha256
    )

    if (-not (Test-Path $ImagePath)) {
        throw "image not found on VM: $ImagePath"
    }

    # An explicit scratch path belongs to a single check. Never reuse a
    # wrapper that Windows has already mounted or may have changed.
    if ($ScratchVhd -and $ExpectedImageSha256 -notmatch '^[0-9a-f]{64}$') {
        throw '-ScratchVhd requires -ExpectedImageSha256'
    }
    if ($ExpectedImageSha256 -and -not $ScratchVhd) {
        throw '-ExpectedImageSha256 requires -ScratchVhd'
    }
    $Vhd = if ($ScratchVhd) { $ScratchVhd } else { Get-VhdPathFor -ImagePath $ImagePath }
    if ($ScratchVhd -and (Test-Path -LiteralPath $Vhd)) {
        throw "Disposable VHD already exists: $Vhd"
    }

    # Belt-and-braces: tear down any orphaned mount of this Vhd path
    # before we look at the file. A crashed prior run could leave the
    # VHD both on disk *and* attached — the reuse fast path below
    # would then return early and the caller's Mount-VhdAndGetLetter
    # would fail trying to remount an already-attached image. Run this
    # before the existence check so both paths self-heal.
    if (-not $ScratchVhd) {
        try {
            Get-DiskImage -ImagePath $Vhd -EA SilentlyContinue |
                Where-Object Attached |
                Dismount-DiskImage -EA SilentlyContinue | Out-Null
        } catch { }
    }

    # Already-streamed VHD from a prior op — fast path: skip the
    # rust-img-vhd + stream phase, just return the path.
    #
    # Stale-VHD detection: if the .img is *newer* than the .vhd, a
    # mac-side op (or a re-ship-to-vm) modified the source bytes after
    # the VHD was last streamed. Reusing the VHD would mount the
    # OLD bytes — the round-trip win-format scenarios depend on this
    # detection (`win:format -> ship-to-host -> mac:write -> ship-to-vm
    # -> win:chkdsk`: the second win-* op must see the post-mac-write
    # bytes, not the pre-mac-write ones from the prior win-format).
    # Wipe the stale VHD and fall through to rebuild.
    if (Test-Path $Vhd) {
        $imgWriteTime = (Get-Item $ImagePath).LastWriteTimeUtc
        $vhdWriteTime = (Get-Item $Vhd).LastWriteTimeUtc
        if ($imgWriteTime -le $vhdWriteTime) {
            return @{ Vhd = $Vhd }
        }
        # .img is newer — VHD is stale. Delete and rebuild.
        Remove-Item -LiteralPath $Vhd -Force -EA SilentlyContinue
        if (Test-Path -LiteralPath $Vhd) {
            throw "Stale VHD could not be removed: $Vhd (img mtime $imgWriteTime > vhd mtime $vhdWriteTime)"
        }
    }

    # Sized just larger than the .img so the GPT slack fits, in bytes.
    # `create` rounds a size up to a whole CHS geometry, so the wrapper
    # can come out a little larger than asked; the slack absorbs it.
    $rawSize          = (Get-Item $ImagePath).Length
    $rawSizeMb        = [int][Math]::Ceiling($rawSize / 1MB)
    $wrapperMb        = $rawSizeMb + 64
    $wrapperSizeBytes = [int64]$wrapperMb * 1MB

    $formatArgs = if ($ScratchVhd) {
        @('--block-size', $script:SlateVhdBlockSize, '--type', 'dynamic')
    } elseif ($Disposable) {
        @('--type', 'dynamic')
    } else {
        @('--type', 'fixed')
    }
    & rust-img-vhd img $Vhd create $wrapperSizeBytes @formatArgs *> "$Diag\wrapper-create.txt"
    if ($LASTEXITCODE -ne 0) {
        throw "rust-img-vhd img create failed exit=$LASTEXITCODE (see wrapper-create.txt)"
    }
    if (-not $ScratchVhd) { fsutil sparse setflag $Vhd 0 | Out-Null }

    # PowerShell variable names are case-insensitive — assigning the
    # Mount-DiskImage CimInstance to `$vhd` would silently overwrite
    # the `$Vhd` path string, breaking the `Dismount-DiskImage -ImagePath
    # $Vhd` call below and the returned hashtable's `Vhd` field. Use
    # a distinct name for the CimInstance.
    $mountedImg = Mount-DiskImage -ImagePath $Vhd -PassThru
    Start-Sleep -Seconds 2
    Initialize-Disk -Number $mountedImg.Number -PartitionStyle GPT
    Start-Sleep -Seconds 2
    $disk = Get-Disk -Number $mountedImg.Number
    $part = New-Partition -DiskNumber $mountedImg.Number -UseMaximumSize -AssignDriveLetter:$false
    if ($part.Size -lt $rawSize) {
        throw "partition smaller than raw image ($($part.Size) < $rawSize)"
    }

    if ($ScratchVhd) {
        # Windows assigned the GPT offset while the partition was blank.
        # Keep the dynamic carrier detached for both the copy and its hash so
        # ntfs.sys can first see the data only after it has been verified.
        Dismount-ScratchVhd -Vhd $Vhd -TimeoutSeconds 120
        Assert-VhdDetached $Vhd
        Write-DynamicVhdPartition -ImagePath $ImagePath -Vhd $Vhd -Offset $part.Offset
        if ((Get-DynamicVhdPartitionHash -Vhd $Vhd -Offset $part.Offset -Length $rawSize) -ne $ExpectedImageSha256) {
            throw "VHD partition differs from source image: $ImagePath"
        }
        return @{ Vhd = $Vhd; Disk = $disk }
    }

    # Take the disk offline before opening the raw `\\.\PhysicalDriveN`
    # handle — the volume layer otherwise auto-detects the new partition
    # and locks it, which makes chunked writes return "Access to the
    # path is denied." See PR #14 for the full story.
    Set-Disk -Number $disk.Number -IsOffline $true
    $writeFailed = $false
    try {
        $rawPath = "\\.\PhysicalDrive$($disk.Number)"
        # Raw device writes are padded to the disk's physical sector size.
        Write-VhdPartitionFromImage -ImagePath $ImagePath -Destination $rawPath `
            -Offset $part.Offset -SectorSize $disk.PhysicalSectorSize
    } catch {
        $writeFailed = $true
        throw
    } finally {
        if ($writeFailed) {
            Set-Disk -Number $disk.Number -IsOffline $false -EA SilentlyContinue
        } else {
            Set-Disk -Number $disk.Number -IsOffline $false -EA Stop
        }
    }

    # Dismount the just-streamed VHD. The caller's Mount-VhdAndGetLetter
    # remounts it so ntfs.sys re-recognises the populated partition and
    # assigns a drive letter.
    Dismount-DiskImage -ImagePath $Vhd | Out-Null

    return @{ Vhd = $Vhd; Disk = $disk }
}

# Mount the VHD, wait for ntfs.sys to assign a drive letter (with a
# manual Set-Partition fallback if auto-assignment doesn't happen
# within 10s). Returns the bare letter (e.g. "E"). Throws if no letter
# can be obtained.
function Mount-VhdAndGetLetter {
    param([Parameter(Mandatory=$true)] [string]$Vhd)

    # Settle pause outside the lock: let any prior Dismount-DiskImage complete
    # before we enter the critical section. The old monolithic win-chkdsk.ps1
    # had this between dismount and remount; the lib refactor split those
    # across functions and dropped it. Kept here so ntfs.sys has a chance to
    # finish tearing down before we snapshot the letter table.
    Start-Sleep -Seconds 1

    # Mount the VHD. -PassThru gives us a disk number that is unique to
    # THIS VHD — no shared state with concurrent scripts.
    # Distinct variable name avoids case-insensitive collision with $Vhd.
    $mountedImg = Mount-DiskImage -ImagePath $Vhd -PassThru
    $diskNumber = $mountedImg.Number

    # Phase 1 (lock-free): poll for the drive letter Windows auto-assigns
    # to NTFS volumes. We query specifically our disk number so there is no
    # race with other concurrent mounts — each VHD has its own disk number
    # and its own partitions. No lettersBefore/lettersAfter diff needed.
    $letter = $null
    for ($i = 0; $i -lt 10; $i++) {
        Start-Sleep -Seconds 1
        $part = Get-Partition -DiskNumber $diskNumber -EA SilentlyContinue |
            Where-Object { $_.Type -ne 'Reserved' -and $_.DriveLetter } |
            Select-Object -First 1
        if ($part) { $letter = "$($part.DriveLetter)"; break }
    }
    if ($letter) { return $letter }

    # Phase 2 (locked): Set-Partition fallback for RAW volumes (win-format
    # scenarios where the partition has no filesystem yet and Windows will
    # not auto-assign a letter). Lock prevents two concurrent RAW-volume
    # scripts from picking the same unused letter simultaneously.
    Acquire-DriveLock
    try {
        $disk2 = Get-Disk -Number $diskNumber
        $partition = Get-Partition -DiskNumber $disk2.Number |
            Where-Object { $_.Type -ne 'Reserved' } | Select-Object -First 1
        $used = (Get-Volume | ForEach-Object { $_.DriveLetter }) +
                (Get-PSDrive -PSProvider FileSystem | ForEach-Object { $_.Name })
        foreach ($c in [char[]](68..90)) {
            if ($c -notin $used) {
                try {
                    Set-Partition -DiskNumber $disk2.Number `
                        -PartitionNumber $partition.PartitionNumber `
                        -NewDriveLetter $c -ErrorAction Stop
                    $letter = "$c"; break
                } catch { }
            }
        }
    } finally {
        Release-DriveLock
    }
    if (-not $letter) { throw "no drive letter assigned" }
    return "$letter"
}

# Read the partition contents out of the VHD and write them back over
# the .img file. The inverse of the byte
# stream `Initialize-VhdFromImg` does on the way in — without this
# the .img on the VM stays at whatever bytes it had at ship-to-vm
# time (zeros for `win-format-*` scenarios), even though the VHD
# wrapper now holds the win-* op's writes. The result: `ship-to-host`
# would pull back a stale .img that doesn't reflect anything Windows
# did, and the follow-on mac-* ops (mac-enumerate, mac-rm, …) all
# fail on the zero-filled buffer.
#
# Windows detaches the disk first: the detach dismounts the volume the
# way Windows ends its own use of a disk, flushing it and writing its
# final checkpoint. The fixed VHD then holds the disk's bytes from offset
# 0, so the partition is read from the wrapper file itself, and
# `(Get-Item .img).Length` bytes go back into the .img. No forced
# dismount and no offline/online cycle: a forced `fsutil volume
# dismount` before taking the disk offline left the next detach hung in
# the storage service (full runs 38874733868, 38897625186, 38908178473),
# and taking it offline without one raced NTFS's final checkpoint
# (sparse 4k scenario, CI run 38819803270).
# Returns with the VHD detached.
#
# **`DetachOnly`** makes the same checks and the same detach, and copies
# nothing: for an .img the caller deletes next.
#
# Idempotent for read-only ops (chkdsk readonly etc.) — the partition
# bytes match what was streamed in, so the .img stays byte-identical.
# We accept the wasted IO for the read-only case to keep the
# Dismount-VhdAndCleanup contract uniform: "after this returns, the
# .img file reflects the post-op state of the volume."
function Sync-VhdToImg {
    param(
        [Parameter(Mandatory=$true)] [string]$Vhd,
        [Parameter(Mandatory=$true)] [string]$ImagePath,
        [switch]$DetachOnly
    )

    # The VHD must still be attached, for its partition's offset and
    # size. Callers run this before `Dismount-VhdAndCleanup`, which
    # finds it already detached.
    $mountedImg = Get-DiskImage -ImagePath $Vhd -EA SilentlyContinue
    if (-not $mountedImg -or -not $mountedImg.Attached) {
        throw "Sync-VhdToImg: VHD not attached: $Vhd"
    }
    $disk = Get-Disk -Number $mountedImg.Number
    $part = Get-Partition -DiskNumber $disk.Number |
        Where-Object { $_.Type -ne 'Reserved' } | Select-Object -First 1
    if (-not $part) {
        throw "Sync-VhdToImg: no data partition on disk $($disk.Number)"
    }
    $imgSize = (Get-Item $ImagePath).Length
    if ($part.Size -lt $imgSize) {
        throw ("Sync-VhdToImg: partition smaller than .img " +
               "(part=$($part.Size) img=$imgSize)")
    }

    # Windows' own detach, then the bytes it left in the fixed VHD. A
    # detach that fails is the sync's failure: the wrapper may not hold
    # the volume's final state. So is one that does not finish in time.
    $offset = [long]$part.Offset
    Dismount-VhdWithLimit -Vhd $Vhd -Phase 'Sync-VhdToImg'
    if ($DetachOnly) { return }
    # The .img is made sparse and emptied, and only the blocks of the
    # partition that hold data are written into it: a fixture image is
    # mostly zeros, and copying it in full wrote every byte again. Each
    # block is hashed on the way in, and the .img is hashed after the
    # flush, so a hole that does not read back as zeros fails here.
    Add-VhdPartitionBlockType
    Set-FileSparse -Path $ImagePath
    $src = [System.IO.File]::Open($Vhd, [System.IO.FileMode]::Open,
        [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        $hash = [System.Security.Cryptography.IncrementalHash]::CreateHash(
            [System.Security.Cryptography.HashAlgorithmName]::SHA256)
        $dst = [System.IO.File]::Open($ImagePath, [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)
        try {
            $dst.SetLength(0)
            $dst.SetLength($imgSize)
            $src.Seek($offset, [System.IO.SeekOrigin]::Begin) | Out-Null
            $buf = New-Object byte[] 1MB
            [long]$position = 0
            [long]$written = 0
            while ($position -lt $imgSize) {
                $want = [int][Math]::Min($buf.Length, $imgSize - $position)
                $n = [VhdPartitionBlock]::Read($src, $buf, $want)
                if ($n -lt $want) {
                    # A short wrapper is a truncation, not a normal EOF:
                    # never ship a partially synced .img.
                    throw "Sync-VhdToImg: short read from $Vhd; $($imgSize - $position - $n) bytes not copied"
                }
                $hash.AppendData($buf, 0, $n)
                if (-not [VhdPartitionBlock]::IsZero($buf, $n)) {
                    $dst.Seek($position, [System.IO.SeekOrigin]::Begin) | Out-Null
                    $dst.Write($buf, 0, $n)
                    $written += $n
                }
                $position += $n
            }
            $dst.Flush($true)
        } finally { $dst.Close() }
        $expected = [BitConverter]::ToString($hash.GetHashAndReset()).Replace('-', '').ToLowerInvariant()
    } finally { $src.Close() }
    $actual = (Get-FileHash -LiteralPath $ImagePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "Sync-VhdToImg: $ImagePath hashes $actual, the partition $expected"
    }
    Write-Host "Sync-VhdToImg: wrote $written of $imgSize bytes, sha256 $actual"
}

# Mark a file sparse, so a range never written takes no space and costs no
# write. NTFS otherwise fills the gap before a write past the valid data with
# zeros. Elsewhere a file extended past its end is a hole already.
function Set-FileSparse {
    param([Parameter(Mandatory=$true)] [string]$Path)
    if ([System.Environment]::OSVersion.Platform -ne [System.PlatformID]::Win32NT) { return }
    $out = & fsutil sparse setflag $Path 2>&1
    if ($LASTEXITCODE -ne 0) { throw "fsutil sparse setflag $Path failed exit=$($LASTEXITCODE): $out" }
}

# Tear down a VHD wrapper (best-effort dismount + remove the file).
# `KeepImage=$true` leaves the source .img and the .vhd in place so a
# follow-on op in the same scenario can mount them again. The final op
# in the scenario should use KeepImage=$false (or call Remove-ScenarioImage
# explicitly) to avoid leaving GiB-sized artefacts on the VM.
#
# **`SyncBack`** (default `$true`): detach, then copy the partition
# bytes out of the fixed VHD back to the `.img` file
# so the `.img` reflects the post-op state of the volume. This is the
# fix for `win-format-*` scenarios where the win-* op's writes land
# in the VHD wrapper and never propagate to the `.img` — see
# `Sync-VhdToImg` for the full rationale. Callers that are sure the
# op was strictly read-only (no volume metadata updates, no
# last-access timestamps) can pass `$false` to skip the sync IO, but
# the default is safe-and-redundant rather than fast-and-wrong. Without
# `KeepImage` the .img is deleted below, so nothing is copied into it: the
# sync only detaches, and reports a failure as it always did.
# **`PreserveSource`** discards a disposable wrapper and leaves the
# original image untouched, including any mount-time metadata changes.
#
# A failed sync or detach is thrown once cleanup is done, and the .vhd is
# removed even with `KeepImage`, so no later op reuses a disk that was never
# proven detached. The throw replaces an `exit 0` in the caller's `try`.
# **`OperationFailed`**: the op already failed, so its own error or exit
# code stands and this one is only a warning.
function Dismount-VhdAndCleanup {
    param(
        [Parameter(Mandatory=$true)] [string]$Vhd,
        [Parameter(Mandatory=$true)] [string]$ImagePath,
        [bool]$KeepImage = $false,
        [bool]$SyncBack = $true,
        [bool]$PreserveSource = $false,
        [bool]$OperationFailed = $false
    )

    if ($PreserveSource) {
        Remove-DisposableVhd $Vhd
        return
    }

    $failure = $null
    if ($SyncBack) {
        try {
            Sync-VhdToImg -Vhd $Vhd -ImagePath $ImagePath -DetachOnly:(-not $KeepImage)
        } catch {
            $failure = $_
            Write-Warning "Sync-VhdToImg failed (cleaning up): $_"
        }
    }

    # A detach that just ran out of time is not tried again: the limits
    # would add up past the job's own.
    if (-not ($failure -and $failure.Exception -is [System.TimeoutException])) {
        try {
            $mounted = Get-DiskImage -ImagePath $Vhd -EA SilentlyContinue
            if ($mounted -and $mounted.Attached) {
                Dismount-VhdWithLimit -Vhd $Vhd -Phase 'Dismount-VhdAndCleanup' `
                    -Limits $script:VhdDetachCleanupSeconds
            }
        } catch {
            Write-Warning "Dismount-VhdAndCleanup could not detach: $_"
            if (-not $failure) { $failure = $_ }
        }
    }

    if ($KeepImage -and -not $failure) { return }

    # Best-effort delete with explicit verification on both files.
    # Silently swallowing a cleanup failure was the bug PR #9 fixed for
    # the .img; the .vhd needs the same treatment because
    # Initialize-VhdFromImg uses .vhd existence as its idempotency
    # signal — a silently-failed wrapper cleanup would cause the next
    # scenario to skip the create+stream phase and remount stale data.
    Remove-Item -LiteralPath $Vhd -Force -EA SilentlyContinue
    if (Test-Path -LiteralPath $Vhd) {
        Write-Warning "Failed to remove VHD wrapper: $Vhd"
    }
    if (-not $KeepImage) {
        Remove-Item -LiteralPath $ImagePath -Force -EA SilentlyContinue
        if (Test-Path -LiteralPath $ImagePath) {
            Write-Warning "Failed to remove shipped image: $ImagePath"
        }
    } elseif (Test-Path -LiteralPath $Vhd) {
        # Windows still holds the .vhd. A newer .img makes it stale, so
        # Initialize-VhdFromImg refuses it instead of reusing it.
        try {
            [System.IO.File]::SetLastWriteTimeUtc($ImagePath,
                [System.IO.File]::GetLastWriteTimeUtc($Vhd).AddSeconds(2))
        } catch { Write-Warning "Could not mark $Vhd stale: $_" }
    }
    if ($failure -and -not $OperationFailed) { throw $failure }
}
