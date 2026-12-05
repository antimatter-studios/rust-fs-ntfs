# tests/scripts/sync-vhd-order.ps1 -- Sync-VhdToImg lets Windows detach the
# VHD, then copies the partition out of the fixed wrapper file, driven
# through the real function with the storage cmdlets replaced by recording
# mocks.
#
#   pwsh -NoProfile -File tests/scripts/sync-vhd-order.ps1
#
# CI runs it in the ubuntu-latest "Sync-VhdToImg order test" step.
#
# The wrapper file holds the volume's bytes as Windows leaves them: 0xD1
# while the disk is attached, as if NTFS could still be writing, and 0xC1
# once the detach has flushed it. The copied .img is therefore the record
# of what the copy saw, beside the call log. A forced `fsutil volume
# dismount` or an offline/online cycle is recorded too, and refused: the
# first left the next detach hung in the storage service (full runs
# 38874733868, 38897625186, 38908178473).
#
# Each mutant below is the real function with one change, and each must be
# caught: a guard that cannot fail is no guard.

$ErrorActionPreference = 'Stop'

$script:fails = 0
function Ok($what) { Write-Host "ok   $what" }
function Fail($what) { Write-Host "FAIL $what"; $script:fails++ }
function Check($cond, $what) { if ($cond) { Ok $what } else { Fail $what } }

# _lib.ps1 prepends a Windows-style cargo path to PATH; keep this host's.
$savedPath = $env:PATH
. "$PSScriptRoot/../../scripts/fs-windows-test-harness/_lib.ps1"
$env:PATH = $savedPath

$script:DiskNumber = 7
$script:Offset = 4096
$script:ImgSize = 8192
$script:Work = [IO.Path]::Combine([IO.Path]::GetTempPath(), "sync-vhd-order-$PID")
$script:Img = [IO.Path]::Combine($script:Work, 'scenario.img')
$script:Vhd = [IO.Path]::Combine($script:Work, 'scenario.vhd')
[IO.Directory]::CreateDirectory($script:Work) | Out-Null

$script:Log = [System.Collections.Generic.List[string]]::new()
$script:DetachFails = $false
$script:GoneWhileStalled = $false
$script:StaysAttached = $false
$script:KeepBytes = $false

function Get-DiskImage {
    [CmdletBinding()] param([string]$ImagePath)
    [pscustomobject]@{ ImagePath = $ImagePath; Attached = [IO.File]::Exists($script:AttachedFile); Number = $script:DiskNumber }
}
function Get-Disk {
    [CmdletBinding()] param([int]$Number)
    [pscustomobject]@{ Number = $Number; PhysicalSectorSize = 512 }
}
function Get-Partition {
    [CmdletBinding()] param([int]$DiskNumber)
    [pscustomobject]@{ Type = 'Reserved'; Size = 1MB; Offset = 0 }
    [pscustomobject]@{ Type = 'Basic'; Size = $script:ImgSize; Offset = $script:Offset }
}
function Get-Volume {
    [CmdletBinding()] param($Partition)
    [pscustomobject]@{ DriveLetter = 'E' }
}
function fsutil {
    $script:Log.Add("fsutil $($args -join ' ')")
    $global:LASTEXITCODE = 0
}
function Set-Disk {
    [CmdletBinding()] param([int]$Number, [bool]$IsOffline)
    $script:Log.Add("Set-Disk $Number offline=$IsOffline")
}
# The detach runs in a process of its own, which these functions cannot
# reach, so the process gets its own mocks, put before the real command.
# They act on files: 'attached' exists while the disk is attached, and
# 'log' records each detach. 'stalls' holds how many more detaches hang.
$script:AttachedFile = [IO.Path]::Combine($script:Work, 'attached')
$script:LogFile = [IO.Path]::Combine($script:Work, 'log')
$script:StallFile = [IO.Path]::Combine($script:Work, 'stalls')
$realCommand = ${function:Get-VhdDetachCommand}
function Get-VhdDetachCommand([string]$Vhd) {
    $mocks = @'
function Get-DiskImage {
    [CmdletBinding()] param([string]$ImagePath)
    [pscustomobject]@{ Attached = [IO.File]::Exists('@WORK@/attached') }
}
function Dismount-DiskImage {
    [CmdletBinding()] param([string]$ImagePath)
    [IO.File]::AppendAllText('@WORK@/log', "Dismount-DiskImage`n")
    $stalls = [int][IO.File]::ReadAllText('@WORK@/stalls')
    if ($stalls -gt 0) {
        [IO.File]::WriteAllText('@WORK@/stalls', "$($stalls - 1)")
        if ('@GONE@' -eq 'True') { [IO.File]::Delete('@WORK@/attached') }
        [Threading.Thread]::Sleep(120000)
    }
    # As the storage module reports one: a non-terminating error.
    if ('@FAILS@' -eq 'True') { Write-Error 'Dismount-DiskImage: the device is busy'; return }
    if ('@STAYS@' -eq 'True') { return }
    # The block checks write their own partition and need it kept as it is.
    if ('@KEEPBYTES@' -ne 'True') {
        $bytes = [IO.File]::ReadAllBytes($ImagePath)
        for ($i = @OFFSET@; $i -lt @OFFSET@ + @SIZE@; $i++) { $bytes[$i] = 0xC1 }
        [IO.File]::WriteAllBytes($ImagePath, $bytes)
    }
    [IO.File]::Delete('@WORK@/attached')
}

'@
    $mocks = $mocks.Replace('@WORK@', $script:Work).Replace('@FAILS@', "$script:DetachFails").
        Replace('@GONE@', "$script:GoneWhileStalled").Replace('@STAYS@', "$script:StaysAttached").
        Replace('@KEEPBYTES@', "$script:KeepBytes").Replace('@OFFSET@', "$script:Offset").Replace('@SIZE@', "$script:ImgSize")
    $mocks + (& $realCommand $Vhd)
}
# A fixed VHD: the disk's bytes from offset 0, then a 512-byte footer.
function Write-Wrapper([byte]$fill) {
    $bytes = [byte[]]::new($script:Offset + $script:ImgSize + 512)
    for ($i = $script:Offset; $i -lt $script:Offset + $script:ImgSize; $i++) { $bytes[$i] = $fill }
    [IO.File]::WriteAllBytes($script:Vhd, $bytes)
}

function Reset-Scenario([bool]$detachFails) {
    $script:Log.Clear()
    $script:DetachFails = $detachFails
    $script:GoneWhileStalled = $false
    $script:StaysAttached = $false
    $script:KeepBytes = $false
    [IO.File]::WriteAllText($script:AttachedFile, '')
    [IO.File]::WriteAllText($script:LogFile, '')
    [IO.File]::WriteAllText($script:StallFile, '0')
    [IO.File]::WriteAllBytes($script:Img, [byte[]](,0xAA * $script:ImgSize))
    Write-Wrapper 0xD1
}
function Img-Fill {
    $u = @([IO.File]::ReadAllBytes($script:Img) | Select-Object -Unique)
    if ($u.Count -eq 1) { '{0:X2}' -f $u[0] } else { 'mixed' }
}
# Every detach and every forced dismount or offline step, in one string.
function Call-Log {
    @($script:Log) + @([IO.File]::ReadAllLines($script:LogFile)) -join ' | '
}
function Is-Attached { [IO.File]::Exists($script:AttachedFile) }
function Observe([bool]$detachFails, [int]$stalls = 0, [bool]$gone = $false, [bool]$stays = $false) {
    Reset-Scenario $detachFails
    [IO.File]::WriteAllText($script:StallFile, "$stalls")
    $script:GoneWhileStalled = $gone
    $script:StaysAttached = $stays
    $err = $null
    try { Sync-VhdToImg -Vhd $script:Vhd -ImagePath $script:Img } catch { $err = "$_" }
    [pscustomobject]@{ Err = $err; Order = (Call-Log); Fill = (Img-Fill) }
}

$Detach = 'Dismount-DiskImage'
function Success-Holds($o) { ($null -eq $o.Err) -and ($o.Order -eq $Detach) -and ($o.Fill -eq 'C1') }
function Failure-Holds($o) {
    ($o.Err -like '*device is busy*') -and ($o.Order -eq $Detach) -and ($o.Fill -eq 'AA')
}

# The real function, Windows detaching the VHD.
$o = Observe $false
Check ($null -eq $o.Err) "a successful detach lets the sync finish (error: $($o.Err))"
Check ($o.Order -eq $Detach) "the sync detaches the VHD and nothing else: no fsutil dismount, no offline/online cycle (saw: $($o.Order))"
Check ($o.Fill -eq 'C1') "the .img holds the bytes the wrapper had after the detach (fill $($o.Fill))"
Check (-not (Is-Attached)) 'the sync returns with the VHD detached'

# The real function, the detach refused.
$o = Observe $true
Check ($o.Err -like '*device is busy*') "a failed detach fails the sync, naming the error (error: $($o.Err))"
Check ($o.Fill -eq 'AA') "a failed detach leaves the .img untouched (fill $($o.Fill))"

# A detach that says it worked but leaves the disk attached.
$o = Observe $false -stays $true
Check ($o.Err -like '*still attached*') "a disk still attached after the detach fails the sync (error: $($o.Err))"
Check ($o.Fill -eq 'AA') "a disk still attached leaves the .img untouched (fill $($o.Fill))"

# A detach that does not finish, in a real process killed at the limit.
# The first limit leaves room for the process to start and reach its stall.
$script:VhdDetachTimeoutSeconds = 5
$script:VhdDetachRetrySeconds = 5
function Stuck-Holds($o) {
    ($o.Err -like 'Sync-VhdToImg: detach of *did not finish within 5 s, then 5 s*') -and
    ($o.Order -eq "$Detach | $Detach") -and ($o.Fill -eq 'AA')
}
$watch = [Diagnostics.Stopwatch]::StartNew()
$o = Observe $false -stalls 9
Check (Stuck-Holds $o) "a stuck detach is tried twice, then fails naming the phase, and the .img is untouched (error: $($o.Err); saw: $($o.Order); fill $($o.Fill))"
Check ($watch.Elapsed.TotalSeconds -lt 40) "a stuck detach ends at its limits ($([int]$watch.Elapsed.TotalSeconds) s)"
$o = Observe $false -stalls 1
Check (($null -eq $o.Err) -and ($o.Order -eq "$Detach | $Detach") -and ($o.Fill -eq 'C1')) "a detach that finishes on the second try lets the sync finish (error: $($o.Err); saw: $($o.Order); fill $($o.Fill))"
$o = Observe $false -stalls 1 -gone $true
Check (($o.Err -like '*no longer attached*') -and ($o.Order -eq $Detach) -and ($o.Fill -eq 'AA')) "a disk that went away under a stuck detach is not read (error: $($o.Err); fill $($o.Fill))"

# A VHD that is not attached has no partition to read.
Reset-Scenario $false
[IO.File]::Delete($script:AttachedFile)
$err = $null
try { Sync-VhdToImg -Vhd $script:Vhd -ImagePath $script:Img } catch { $err = "$_" }
Check ($err -like '*VHD not attached*') "a detached VHD fails the sync by name (error: $err)"

# Cleanup after a failed sync: both scratch files go, then the sync's error
# is thrown, so the op cannot pass on an image Windows never finished.
function Observe-Cleanup([hashtable]$with, [bool]$detachFails, [int]$stalls = 0, [bool]$gone = $false) {
    Reset-Scenario $detachFails
    [IO.File]::WriteAllText($script:StallFile, "$stalls")
    $script:GoneWhileStalled = $gone
    $err = $null
    $script:warn = ''
    try {
        Dismount-VhdAndCleanup -Vhd $script:Vhd -ImagePath $script:Img @with `
            -WarningVariable script:warn -WarningAction SilentlyContinue
    } catch { $err = "$_" }
    [pscustomobject]@{ Err = $err; Order = (Call-Log); Warn = "$script:warn"
        Vhd = [IO.File]::Exists($script:Vhd); Img = [IO.File]::Exists($script:Img) }
}
$o = Observe-Cleanup @{} $true
Check ($o.Err -like '*Sync-VhdToImg*device is busy*') "cleanup throws the failed sync (error: $($o.Err))"
Check ($o.Order -eq "$Detach | $Detach") "cleanup retries a refused detach (saw: $($o.Order))"
Check (-not $o.Vhd -and -not $o.Img) 'cleanup removes the scratch .vhd and the .img after a failed sync'
$o = Observe-Cleanup @{ OperationFailed = $true } $true
Check (($null -eq $o.Err) -and ($o.Warn -like '*Sync-VhdToImg failed*device is busy*')) "an op that already failed keeps its own error; the sync's is a warning (error: $($o.Err); warned: $($o.Warn))"
Check (-not $o.Vhd) 'the unproven .vhd of a failed op is removed'
$o = Observe-Cleanup @{ KeepImage = $true } $false -stalls 2
Check (($o.Err -like '*did not finish*') -and -not $o.Vhd -and $o.Img) "KeepImage does not keep the .vhd of a stuck detach (error: $($o.Err); vhd kept: $($o.Vhd))"
Check ($o.Order -eq "$Detach | $Detach") "cleanup does not repeat a detach that ran out of time (saw: $($o.Order))"
$o = Observe-Cleanup @{ KeepImage = $true } $false -stalls 1 -gone $true
Check (($o.Err -like '*no longer attached*') -and -not $o.Vhd) "KeepImage does not keep a .vhd whose detach was killed (error: $($o.Err); vhd kept: $($o.Vhd))"
$script:VhdDetachCleanupSeconds = 5
$o = Observe-Cleanup @{ KeepImage = $true; SyncBack = $false } $false -stalls 9
Check (($o.Err -like 'Dismount-VhdAndCleanup*within 5 s;*') -and ($o.Order -eq $Detach) -and -not $o.Vhd) "cleanup's own detach gets one short try and throws (error: $($o.Err); saw: $($o.Order))"
$o = Observe-Cleanup @{ KeepImage = $true } $false
Check (($null -eq $o.Err) -and $o.Vhd -and $o.Img) "KeepImage keeps both files after a good sync (error: $($o.Err))"

# A .vhd Windows will not let go of is made stale, so the next op refuses it.
function Remove-Item { [CmdletBinding()] param($LiteralPath, [switch]$Force) }
$o = Observe-Cleanup @{ KeepImage = $true } $true
$next = $null
try { Initialize-VhdFromImg -ImagePath $script:Img -Diag $script:Work | Out-Null } catch { $next = "$_" }
Check ($o.Vhd -and ($next -like '*Stale VHD could not be removed*')) "a .vhd that cannot be removed is refused by the next op (error: $next)"
Microsoft.PowerShell.Management\Remove-Item function:Remove-Item

# The real win-delete.ps1 in its own process, whose try ends in `exit 0` or
# `exit 1`, with a _lib.ps1 whose sync always fails.
$opDir = [IO.Path]::Combine($script:Work, 'op')
[IO.Directory]::CreateDirectory($opDir) | Out-Null
$harness = [IO.Path]::Combine($PSScriptRoot, '..', '..', 'scripts', 'fs-windows-test-harness')
Copy-Item ([IO.Path]::Combine($harness, 'win-delete.ps1')) $opDir
$lib = ('Test-VhdAttached', 'Assert-VhdDetached', 'Get-VhdPathFor', 'Dismount-VhdAndCleanup' | ForEach-Object {
    "function $_ {`n" + (Get-Item "function:$_").Definition + "`n}" }) -join "`n"
$lib += @'

function Initialize-VhdFromImg { param($ImagePath, $Diag) [pscustomobject]@{ Vhd = $ImagePath } }
function Mount-VhdAndGetLetter { param($Vhd) 'Q' }
function Sync-VhdToImg { param($Vhd, $ImagePath) throw 'sync is stuck' }
function Get-DiskImage { [CmdletBinding()] param($ImagePath) [pscustomobject]@{ Attached = $false } }
function Remove-Item {
    [CmdletBinding()] param($LiteralPath, [switch]$Force, [switch]$Recurse)
    if ($env:OP_FAILS -and "$LiteralPath" -like 'Q:*') { throw 'delete was refused' }
}
function Test-Path { $false }
'@
# The scripts load it as "$PSScriptRoot\_lib.ps1"; pwsh reads that as a path.
[IO.File]::WriteAllText([IO.Path]::Combine($opDir, '_lib.ps1'), $lib)
foreach ($case in @(@('', 1, 'sync is stuck'), @('1', 1, 'delete was refused'))) {
    $env:OP_FAILS = $case[0]
    $out = & (Get-Process -Id $PID).Path -NoProfile -File ([IO.Path]::Combine($opDir, 'win-delete.ps1')) `
        -ImagePath $script:Img -Path '/F.txt' -Diag $script:Work 2>&1 | Out-String
    $said = $out + $(if ([IO.File]::Exists("$script:Work/delete-error.txt")) { [IO.File]::ReadAllText("$script:Work/delete-error.txt") })
    $code = $LASTEXITCODE
    $named = if ($case[0]) { 'the op that failed keeps its own error' } else { 'a failed sync beats the exit 0 in the op' }
    Check (($code -eq $case[1]) -and ($said -like "*$($case[2])*")) "win-delete.ps1: $named (exit $code; said: $($said.Trim()))"
}
$env:OP_FAILS = $null

# Every op tells cleanup when it has already failed.
foreach ($op in [IO.Directory]::GetFiles($harness, 'win-*.ps1')) {
    $text = [IO.File]::ReadAllText($op)
    if ($text.Contains('    Dismount-VhdAndCleanup ') -and
        -not ($text.Contains('$opFailed = $true') -and $text.Contains('-OperationFailed $opFailed'))) {
        Fail "$([IO.Path]::GetFileName($op)) does not pass -OperationFailed"
    }
}

# A successful sync leaves cleanup nothing to detach.
Reset-Scenario $false
Dismount-VhdAndCleanup -Vhd $script:Vhd -ImagePath $script:Img | Out-Null
Check ((Call-Log) -eq $Detach) "cleanup after a successful sync detaches nothing more (saw: $(Call-Log))"

# An image the cleanup deletes is never written; one it keeps holds the
# bytes after the detach. The bytes are read at the moment cleanup would
# delete the .img, through a stand-in for Remove-Item.
function Cleanup-Fill([bool]$keep) {
    Reset-Scenario $false
    $script:FillAtDelete = 'not deleted'
    function Remove-Item {
        # The harness passes several paths at once (the detach's .out and .err).
        [CmdletBinding()] param([string[]]$LiteralPath, [switch]$Force)
        foreach ($p in $LiteralPath) {
            if ($p -eq $script:Img) { $script:FillAtDelete = Img-Fill }
            [IO.File]::Delete($p)
        }
    }
    Dismount-VhdAndCleanup -Vhd $script:Vhd -ImagePath $script:Img -KeepImage $keep | Out-Null
    if ($keep) { Img-Fill } else { $script:FillAtDelete }
}
$fill = Cleanup-Fill $false
Check ($fill -eq 'AA') "cleanup copies nothing into an .img it deletes (fill $fill)"
Check ((Call-Log) -eq $Detach) "cleanup of a deleted .img still detaches once (saw: $(Call-Log))"
$fill = Cleanup-Fill $true
Check ($fill -eq 'C1') "cleanup with KeepImage copies the bytes after the detach (fill $fill)"

# The copy back writes only the partition's blocks that hold data, into an
# .img made sparse and emptied first, and hashes the result against the
# partition. The partition here is data, zeros, data, then a short block of
# zeros, over an .img holding stale bytes everywhere.
$script:Sparse = 0
function Set-FileSparse {
    [CmdletBinding()] param([string]$Path)
    if ($Path -eq $script:Img) { $script:Sparse++ }
}
function Observe-Blocks {
    $savedSize = $script:ImgSize
    $script:ImgSize = 3MB + 4096
    try {
        Reset-Scenario $false
        $script:KeepBytes = $true
        $script:Sparse = 0
        $part = [byte[]]::new($script:ImgSize)
        $part[0] = 0x11; $part[1MB - 1] = 0x22; $part[2MB + 7] = 0x33
        $bytes = [byte[]]::new($script:Offset + $script:ImgSize + 512)
        [Array]::Copy($part, 0, $bytes, $script:Offset, $part.Length)
        [IO.File]::WriteAllBytes($script:Vhd, $bytes)
        $err = $null
        $said = try {
            # The detach's own timing line varies; only the copy's line is checked.
            (Sync-VhdToImg -Vhd $script:Vhd -ImagePath $script:Img 6>&1 |
                ForEach-Object { "$_" } | Where-Object { $_ -notlike '*detach attempt*finished after*' } |
                Out-String).Trim()
        } catch { $err = "$_" }
        $want = [BitConverter]::ToString([Security.Cryptography.SHA256]::HashData($part)).Replace('-', '').ToLowerInvariant()
        $got = (Get-FileHash -LiteralPath $script:Img -Algorithm SHA256).Hash.ToLowerInvariant()
        [pscustomobject]@{ Err = $err; Said = "$said"; Same = ($got -eq $want); Want = $want; Sparse = $script:Sparse }
    } finally { $script:ImgSize = $savedSize }
}
$o = Observe-Blocks
Check ($null -eq $o.Err) "a partition of data and zero blocks syncs (error: $($o.Err))"
Check $o.Same 'the .img is the partition byte for byte, stale bytes under its zero blocks cleared'
Check ($o.Said -eq "Sync-VhdToImg: wrote $(2MB) of $(3MB + 4096) bytes, sha256 $($o.Want)") "only the blocks holding data are written (said: $($o.Said))"
Check ($o.Sparse -eq 1) "the .img is made sparse before it is written (calls: $($o.Sparse))"

# Both detach functions, given a process that behaves as Windows PowerShell
# 5.1's does: its exit code is empty unless Handle was read before it ended
# (job 144524947794). Only Windows CI runs the real 5.1 process.
function Start-Process {
    param($FilePath, $ArgumentList, [switch]$NoNewWindow, [switch]$PassThru,
        $RedirectStandardOutput, $RedirectStandardError)
    $fake = [pscustomobject]@{
        Code = $script:FakeCode; Stuck = $script:FakeStuck; Losing = $script:FakeLosesCode
        Kept = $false; Ended = $false; Kills = 0 }
    $fake | Add-Member ScriptProperty Handle { if (-not $this.Ended) { $this.Kept = $true }; 1 }
    $fake | Add-Member ScriptProperty ExitCode { if ($this.Ended -and $this.Kept -and -not $this.Losing) { $this.Code } }
    $fake | Add-Member ScriptMethod Kill { $this.Kills++; $this.Ended = $true }
    $fake | Add-Member ScriptMethod WaitForExit {
        if ($this.Stuck -and -not $this.Ended) { return $false }
        $this.Ended = $true
        if ($args.Count) { return $true }
    }
    $script:Fake = $fake
    $fake
}
function Observe-Exit([scriptblock]$detach, $code, [bool]$loses = $false, [bool]$stuck = $false) {
    $script:FakeCode = $code; $script:FakeLosesCode = $loses; $script:FakeStuck = $stuck
    $err = $null
    $returned = $null
    try { $returned = & $detach } catch { $err = "$_" }
    [pscustomobject]@{ Err = $err; Returned = $returned; Kills = $script:Fake.Kills }
}
$detaches = [ordered]@{
    'Dismount-ScratchVhd' = { Dismount-ScratchVhd -Vhd $script:Vhd -TimeoutSeconds 1 }
    'Dismount-VhdWithLimit' = { Dismount-VhdWithLimit -Vhd $script:Vhd -Phase 'exit code' -Limits 1 3>$null }
}
foreach ($name in $detaches.Keys) {
    $o = Observe-Exit $detaches[$name] 0
    Check (($null -eq $o.Err) -and ($null -eq $o.Returned)) "${name}: exit code 0 is kept and passes, with no output (error: $($o.Err))"
    $o = Observe-Exit $detaches[$name] 5
    Check ($o.Err -like '*exited 5:*') "${name}: a real non-zero exit code fails (error: $($o.Err))"
    $o = Observe-Exit $detaches[$name] 0 -loses $true
    Check ($o.Err -like '*exit code is missing*') "${name}: a missing exit code fails by name (error: $($o.Err))"
    $o = Observe-Exit $detaches[$name] 0 -stuck $true
    Check (($o.Err -like '*did not*within 1 s*') -and ($o.Kills -eq 1)) "${name}: a stuck process is killed at the limit (error: $($o.Err); kills: $($o.Kills))"

    $whole = (Get-Item "function:$name").Definition
    $unread = $whole.Replace('$null = $p.Handle', '')
    Check ($unread -ne $whole) "${name}: the control finds the Handle read"
    Set-Item "function:script:$name" ([scriptblock]::Create($unread))
    $o = Observe-Exit $detaches[$name] 0
    Check ($null -ne $o.Err) "control: ${name} without the Handle read is caught (error: $($o.Err))"
    Set-Item "function:script:$name" ([scriptblock]::Create($whole))
}
Microsoft.PowerShell.Management\Remove-Item function:Start-Process

# Mutation controls: each mutant must break the property the real function
# was just shown to hold.
$real = ${function:Sync-VhdToImg}.ToString()
function Use-Mutant($name, $from, $to) {
    if (-not $real.Contains($from)) {
        Fail "mutant '$name' no longer matches Sync-VhdToImg; update the control"
        return $false
    }
    Set-Item -Path 'function:script:Sync-VhdToImg' -Value ([scriptblock]::Create($real.Replace($from, $to)))
    return $true
}

$DetachLine = 'Dismount-VhdWithLimit -Vhd $Vhd -Phase ''Sync-VhdToImg'''
if (Use-Mutant 'no detach' $DetachLine '') {
    $o = Observe $false
    Check (-not (Success-Holds $o)) "control: a sync that reads without detaching is caught (saw: $($o.Order); fill $($o.Fill))"
}
$SrcOpen = '$src = [System.IO.File]::Open($Vhd'
if (Use-Mutant 'forced dismount' $SrcOpen ("& fsutil volume dismount E: | Out-Null`n    " + $SrcOpen)) {
    $o = Observe $false
    Check (-not (Success-Holds $o)) "control: a sync that also forces a dismount is caught (saw: $($o.Order); fill $($o.Fill))"
}
if (Use-Mutant 'failure ignored' $DetachLine ('try { ' + $DetachLine + ' } catch { }')) {
    $o = Observe $true
    Check (-not (Failure-Holds $o)) "control: a sync that reads past a failed detach is caught (saw: $($o.Order); fill $($o.Fill))"
    $o = Observe $false -stalls 9
    Check (-not (Stuck-Holds $o)) "control: a sync that reads past a stuck detach is caught (saw: $($o.Order); fill $($o.Fill))"
}
if (Use-Mutant 'copy before delete' 'if ($DetachOnly) { return }' '') {
    $fill = Cleanup-Fill $false
    Check ($fill -ne 'AA') "control: a cleanup that copies into an .img it deletes is caught (fill $fill)"
}
if (Use-Mutant 'not emptied' '$dst.SetLength(0)' '') {
    $o = Observe-Blocks
    Check ($o.Err -like '*hashes*the partition*') "control: stale bytes left under a zero block fail the hash check (error: $($o.Err))"
}
if (Use-Mutant 'hash not checked' 'if ($actual -ne $expected)' 'if ($false)') {
    Set-Item -Path 'function:script:Sync-VhdToImg' -Value ([scriptblock]::Create($real.Replace('if ($actual -ne $expected)', 'if ($false)').Replace('$dst.SetLength(0)', '')))
    $o = Observe-Blocks
    Check (-not $o.Same) "control: without the hash check, stale bytes reach the .img unnoticed"
}
if (Use-Mutant 'zero blocks written' 'if (-not [VhdPartitionBlock]::IsZero($buf, $n))' 'if ($true)') {
    $o = Observe-Blocks
    Check ($o.Said -notlike '*wrote 2097152 of*') "control: writing every block is caught (said: $($o.Said))"
}
if (Use-Mutant 'not sparse' 'Set-FileSparse -Path $ImagePath' '') {
    $o = Observe-Blocks
    Check ($o.Sparse -eq 0) "control: an .img not made sparse is caught (calls: $($o.Sparse))"
}
Set-Item -Path 'function:script:Sync-VhdToImg' -Value ([scriptblock]::Create($real))

# Write-VhdPartitionFromImage, on ordinary files: the partition becomes the
# image byte for byte, zero blocks are not written over zeros, and stale
# bytes under a zero block are cleared. The image is data, zeros, data,
# data, then a short block whose sector padding must be cleared too.
$script:PartOffset = 12800
$imageBytes = [byte[]]::new(4MB + 1000)
$imageBytes[0] = 0x11; $imageBytes[2MB + 5] = 0x22; $imageBytes[3MB - 1] = 0x33
$imageBytes[3MB + 1010] = 0x55; $imageBytes[4MB + 999] = 0x44
$padded = 4MB + 1024
function Hash([byte[]]$bytes) { [BitConverter]::ToString([Security.Cryptography.SHA256]::HashData($bytes)) }
function Stream-Partition([byte]$before) {
    [IO.File]::WriteAllBytes($script:Img, $imageBytes)
    $disk = [byte[]]::new($script:PartOffset + $padded + 512)
    [Array]::Fill($disk, $before)
    [IO.File]::WriteAllBytes($script:Vhd, $disk)
    $said = (Write-VhdPartitionFromImage -ImagePath $script:Img -Destination $script:Vhd `
        -Offset $script:PartOffset -SectorSize 512 6>&1 | Out-String).Trim()
    $expected = [byte[]]::new($disk.Length)
    [Array]::Copy($disk, $expected, $disk.Length)
    [Array]::Clear($expected, $script:PartOffset, $padded)
    [Array]::Copy($imageBytes, 0, $expected, $script:PartOffset, $imageBytes.Length)
    [pscustomobject]@{
        Same = (Hash ([IO.File]::ReadAllBytes($script:Vhd))) -eq (Hash $expected); Said = $said
    }
}
function Wrote($bytes) { "VHD partition stream: wrote $bytes of $padded bytes" }
$o = Stream-Partition 0
Check $o.Same 'a blank partition becomes the image byte for byte'
Check ($o.Said -eq (Wrote (3MB + 1024))) "only the blocks holding data are written to a blank partition (said: $($o.Said))"
$o = Stream-Partition 0xEE
Check $o.Same 'a partition holding stale bytes becomes the image byte for byte, and nothing around it changes'
Check ($o.Said -eq (Wrote $padded)) "every block is written over stale bytes (said: $($o.Said))"

$realStream = ${function:Write-VhdPartitionFromImage}.ToString()
foreach ($mutant in @(
        @('zero blocks trusted without a read', '$write = $had -ne $aligned -or -not [VhdPartitionBlock]::IsZero($existing, $aligned)', '$write = $false', 0xEE),
        @('position not advanced', '$position += $aligned', '$position += 0', 0),
        @('padding not cleared', '[Array]::Clear($buffer, $count, $aligned - $count)', '', 0))) {
    if (-not $realStream.Contains($mutant[1])) { Fail "mutant '$($mutant[0])' no longer matches"; continue }
    Set-Item -Path 'function:script:Write-VhdPartitionFromImage' -Value ([scriptblock]::Create($realStream.Replace($mutant[1], $mutant[2])))
    $o = Stream-Partition $mutant[3]
    Check (-not $o.Same) "control: $($mutant[0]) is caught"
}
if ($realStream.Contains('$write = $true')) {
    Set-Item -Path 'function:script:Write-VhdPartitionFromImage' -Value ([scriptblock]::Create($realStream.Replace('if ($write)', 'if ($true)')))
    $o = Stream-Partition 0
    Check ($o.Said -ne (Wrote (3MB + 1024))) 'control: writing every block is caught'
}
Set-Item -Path 'function:script:Write-VhdPartitionFromImage' -Value ([scriptblock]::Create($realStream))

# Initialize-VhdFromImg streams through it, with the disk offline, and a
# failed stream is thrown with the disk back online.
$init = ${function:Initialize-VhdFromImg}.ToString()
Check ($init -match '(?s)IsOffline \$true.*Write-VhdPartitionFromImage.*catch \{\s*\$writeFailed = \$true\s*throw.*IsOffline \$false') 'the wrapper is streamed while the disk is offline, and a failed stream is thrown'

# A fixed wrapper is written in full before the image goes in; a dynamic one
# only where the image has data. Only a wrapper nobody copies back from may
# be dynamic: Sync-VhdToImg reads the partition straight out of the file,
# which is the disk's bytes only in a fixed VHD. The create is the last
# thing observed: the stand-in fails it, and nothing is attached.
function rust-img-vhd {
    $script:Created = $args -join ' '
    $global:LASTEXITCODE = 1
}
function Created-Type([hashtable]$with) {
    $script:Created = $null
    [IO.File]::WriteAllBytes($script:Img, [byte[]]::new($script:ImgSize))
    if (Test-Path -LiteralPath $script:Vhd) { Remove-Item -LiteralPath $script:Vhd -Force }
    try { Initialize-VhdFromImg -ImagePath $script:Img -Diag $script:Work @with } catch { }
    if ($script:Created -match '--type (\S+)') { $Matches[1] } else { "none: $script:Created" }
}
$t = Created-Type @{}
Check ($t -eq 'fixed') "a wrapper that may be copied back is fixed (saw $t)"
$t = Created-Type @{ Disposable = $true }
Check ($t -eq 'dynamic') "a wrapper deleted with its image is dynamic (saw $t)"

# Every harness script that deletes its image (KeepImage false) asks for the
# dynamic wrapper, and only then.
$harness = [IO.Path]::Combine($PSScriptRoot, '..', '..', 'scripts', 'fs-windows-test-harness')
foreach ($f in Get-ChildItem -LiteralPath $harness -Filter 'win-*.ps1') {
    $text = [IO.File]::ReadAllText($f.FullName)
    if ($text -notmatch 'Dismount-VhdAndCleanup -Vhd \$Vhd -ImagePath \$ImagePath -KeepImage \$KeepImageBool') { continue }
    Check ($text -match 'Initialize-VhdFromImg -ImagePath \$ImagePath -Diag \$Diag -Disposable:\(-not \$KeepImageBool\)') "$($f.Name) asks for a dynamic wrapper exactly when it deletes the image"
}

[IO.Directory]::Delete($script:Work, $true)

if ($script:fails -gt 0) {
    Write-Host "sync-vhd-order: $($script:fails) check(s) failed"
    exit 1
}
Write-Host 'sync-vhd-order: all checks passed'
