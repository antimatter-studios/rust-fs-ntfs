# build-slate-oracle-cases.ps1 -- the Windows half of the Slate checker
# oracle (#687): formatted volumes, each graded by Windows chkdsk.
#
#   pwsh -File test-disks/build-slate-oracle-cases.ps1 -Cli target/test-opt/rust-fs-ntfs.exe
#
# Four 256 MiB volumes, two from each formatter at 4 KiB and 64 KiB
# clusters:
#
#   win-4k, win-64k    Windows' own formatter (Format-Volume, through
#                      New-WindowsFixture). These are the controls: Slate has
#                      to accept what Windows makes before its verdict on
#                      anything else means much.
#   ours-4k, ours-64k  this crate's mkfs.ntfs.
#
# Each image is graded read-only by win-chkdsk.ps1, the matrix's own chkdsk
# step, on a disposable VHD whose partition is verified before mounting.
# The originals are left in -OutDir/images untouched,
# and -OutDir/cases.tsv records for each one its SHA-256 and Windows'
# verdict. scripts/slate-oracle.sh compare reads that table on Linux.
#
# New-WindowsFixture formats the whole scratch partition, which is the
# 256 MiB image plus the wrapper's slack (about 304 MiB), and then keeps
# only the image's first 256 MiB: its boot sector claims more sectors than
# the image holds and its backup boot sector is cut off, so a checker that
# reads the geometry cannot judge it at all (#836). The Windows controls
# therefore shrink their freshly formatted volume to 256 MiB with Windows'
# own Resize-Partition before the capture, and every image, from either
# formatter, must hold the whole volume its boot sector describes.
#
# A case that cannot be graded at all -- no image, no chkdsk record -- stops
# the run. A case Windows grades and does not accept is recorded as
# `not-clean` and left for the comparison to report.
#
# With -SlateWrites and -SlateWriteImages it formats nothing and grades the
# copies Slate's copy-only writer left (#864): the writer's slate-writes.tsv
# and its images/<case>.img. Each copy is graded read-only by chkdsk first,
# and only a copy Windows accepts has its read manifest captured, so a
# volume Windows rejects is never mounted. -OutDir/slate-writes-graded.tsv
# holds one row per writer row: `accepted`, `slate-defect` (chkdsk rejected
# the copy: a Slate writer defect, kept with its chkdsk log, named in the
# job summary and never used to grade our reader; it does not fail the run)
# or `not-written` (the writer left no copy; its own step already failed).
#
# With -Shards N and -Shard K (0 <= K < N) it grades only every Nth case of
# the full ordered list, starting at K, so N Windows jobs share the work that
# no longer fits one job's time (#1445): about 100 s of chkdsk and read
# capture a case. Every shard computes the same order and writes it to
# -OutDir/case-order.txt, and its rows to cases.shard-K.tsv instead of
# cases.tsv; scripts/slate-oracle-cases-merge.sh puts them back together on
# Linux. The Slate write lab source is graded in the shard of the capture it
# was made from, because its check reads that capture's Windows manifest.
#
# Run from the repository root on an elevated Windows host with rust-img-vhd
# on PATH; CI installs the pinned rust-img-vhd before invoking this.
param(
    [string]$Cli,
    [string]$OutDir = 'tmp/slate-oracle',
    [string]$WriterCases,
    [string]$WriterImages,
    [string]$LabSource,
    [string]$SlateWrites,
    [string]$SlateWriteImages,
    [int]$Shard = 0,
    [int]$Shards = 1,
    # The inputs are a disposable download on the output's volume: move them
    # into -OutDir/images instead of writing a second copy of each.
    [switch]$MoveWriterInputs,
    [switch]$TrackGuestWrites
)

$ErrorActionPreference = 'Stop'

. "$PSScriptRoot\..\scripts\fs-windows-test-harness\_lib.ps1"
. "$PSScriptRoot\windows-fixture.ps1"
. "$PSScriptRoot\capture-slate-windows-manifest.ps1"
. "$PSScriptRoot\capture-slate-windows-allocation.ps1"
. "$PSScriptRoot\capture-slate-windows-acl.ps1"
. "$PSScriptRoot\slate-oracle-shards.ps1"

if ([bool]$SlateWrites -ne [bool]$SlateWriteImages) {
    throw 'SlateWrites and SlateWriteImages must be supplied together'
}
if ($SlateWrites -and ($Cli -or $WriterCases -or $LabSource)) {
    throw 'SlateWrites grades Slate-written copies only; it formats no cases'
}
if (-not $SlateWrites -and -not $Cli) { throw 'Cli is required to format the cases' }
if ($Shards -lt 1 -or $Shard -lt 0 -or $Shard -ge $Shards) {
    throw "Shard $Shard of $Shards is not a shard: need 0 <= Shard < Shards"
}
if ($SlateWrites -and $Shards -ne 1) { throw 'SlateWrites grades every copy in one job; it takes no shards' }
$cli = if ($Cli) { (Resolve-Path -LiteralPath $Cli).Path }
$winChkdsk = (Resolve-Path "$PSScriptRoot\..\scripts\fs-windows-test-harness\win-chkdsk.ps1").Path
$out = [System.IO.Path]::GetFullPath($OutDir)
$images = Join-Path $out 'images'
$scratch = Join-Path $out 'scratch'
$manifests = Join-Path $out 'windows-read'
$allocations = Join-Path $out 'windows-alloc'
$acls = Join-Path $out 'windows-acl'
$table = Join-Path $out $(if ($SlateWrites) { 'slate-writes-graded.tsv' } elseif ($Shards -eq 1) { 'cases.tsv' } else { "cases.shard-$Shard.tsv" })
if (Test-Path -LiteralPath $table) {
    # A failed retry cannot export a completed table from a previous run.
    Remove-Item -LiteralPath $table -Force -ErrorAction Stop
}
New-Item -ItemType Directory -Force -Path $images, $scratch, $manifests, $allocations, $acls | Out-Null

function Get-Sha256([string]$Path) {
    (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

# CI downloads the writer artifact on the same volume as the output.
# Moving the disposable inputs into evidence keeps just one raw image.
function Save-WriterImage([string]$Source, [string]$Destination) {
    if ($MoveWriterInputs) {
        Move-Item -LiteralPath $Source -Destination $Destination -Force
    } else {
        Copy-Item -LiteralPath $Source -Destination $Destination -Force
    }
}

# The bytes the boot sector says the volume spans: total sectors plus the
# backup boot sector that follows them, at the bytes-per-sector it names.
function Get-NtfsGeometryBytes([string]$Path) {
    $boot = New-Object byte[] 512
    $stream = [System.IO.File]::OpenRead($Path)
    try {
        if ($stream.Read($boot, 0, 512) -ne 512) { throw "$Path is shorter than a boot sector" }
    } finally { $stream.Close() }
    $oem = [System.Text.Encoding]::ASCII.GetString($boot, 3, 8)
    if ($oem -ne 'NTFS    ') { throw "$Path has no NTFS boot sector (OEM '$oem')" }
    $bytesPerSector = [BitConverter]::ToUInt16($boot, 11)
    $totalSectors = [BitConverter]::ToUInt64($boot, 40)
    ($totalSectors + 1) * $bytesPerSector
}

$cases = @(
    @{ Name = 'win-4k';   Origin = 'windows'; Cluster = 4096 },
    @{ Name = 'win-64k';  Origin = 'windows'; Cluster = 65536 },
    @{ Name = 'ours-4k';  Origin = 'ours';    Cluster = 4096 },
    @{ Name = 'ours-64k'; Origin = 'ours';    Cluster = 65536 }
)
if ($SlateWrites) { $cases = @() }

# The full order of the cases every shard grades a part of: the formatted
# volumes, the writer captures in their table's order, then the lab source.
$labOrigin = 'cli-write-at-win-verify-chkdsk'
$order = @($cases | ForEach-Object { $_.Name })
if ($WriterCases) { $order += @(Import-Csv -LiteralPath $WriterCases -Delimiter "`t" | ForEach-Object { $_.case }) }
if ($LabSource) { $order += 'slate-write-lab-source' }
$shardOf = Get-SlateOracleShardMap -Order $order -Shards $Shards -Follow @{ 'slate-write-lab-source' = $labOrigin }
function Test-InShard([string]$Name) { $shardOf[$Name] -eq $Shard }
$cases = @($cases | Where-Object { Test-InShard $_.Name })

foreach ($case in $cases) {
    $image = Join-Path $images "$($case.Name).img"
    $label = ($case.Name -replace '-', '').ToUpperInvariant()
    if ($case.Origin -eq 'windows') {
        New-WindowsFixture -ImagePath $image -Label $label `
            -AllocationUnitSize $case.Cluster -Populate {
                param($root)
                # Only a larger partition is resized: Windows refuses a resize
                # to the size a partition already has ("The partition is
                # already the requested size"), and a scratch partition comes
                # with or without slack (#1284). A smaller one cannot hold the
                # volume the comparison expects, so the run stops.
                $letter = $root.Substring(0, 1)
                $size = [uint64](Get-Partition -DriveLetter $letter -ErrorAction Stop).Size
                if ($size -lt 256MB) {
                    throw "the scratch partition on ${letter}: is $size bytes, smaller than the $(256MB) bytes the control needs"
                }
                if ($size -gt 256MB) {
                    Resize-Partition -DriveLetter $letter -Size 256MB -ErrorAction Stop
                }
            }
    } else {
        Remove-Item -LiteralPath $image -Force -ErrorAction SilentlyContinue
        & $cli mkfs --size 256M --label $label --cluster-size $case.Cluster $image |
            Set-Content -LiteralPath (Join-Path $out "$($case.Name).mkfs.json")
        if ($LASTEXITCODE -ne 0) { throw "mkfs.ntfs exited $LASTEXITCODE for $($case.Name)" }
    }
    if (-not (Test-Path -LiteralPath $image)) { throw "$($case.Name) left no image at $image" }
    $length = (Get-Item -LiteralPath $image).Length
    $geometry = Get-NtfsGeometryBytes $image
    if ($geometry -gt $length) {
        throw "$($case.Name) is $length bytes but its boot sector describes ${geometry}: the volume was cut short"
    }
}

# These are the actual matrix host recipes, captured before their first
# Windows step (#827). Verify the captured hash before mounting a copy;
# Windows must not silently substitute bytes for the writer's evidence.
if ([bool]$WriterCases -ne [bool]$WriterImages) {
    throw 'WriterCases and WriterImages must be supplied together'
}
if ($WriterCases) {
    $seen = @{}
    foreach ($case in $cases) { $seen[$case.Name] = $true }
    $captures = @(Import-Csv -LiteralPath $WriterCases -Delimiter "`t")
    if ($captures.Count -eq 0) { throw 'WriterCases contains no captured matrix cases' }
    foreach ($capture in $captures) {
        if ($capture.case -notmatch '^[A-Za-z0-9_-]+$' -or $seen.ContainsKey($capture.case) -or
            $capture.scenario -ne $capture.case -or $capture.image -ne "$($capture.case).img" -or
            $capture.sha256 -notmatch '^[0-9a-f]{64}$') {
            throw "Malformed or duplicate writer capture: $($capture.case)"
        }
        $seen[$capture.case] = $true
        if (-not (Test-InShard $capture.case)) { continue }
        $source = Join-Path $WriterImages $capture.image
        if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
            throw "Writer artifact is missing the image for producer case '$($capture.case)' at $source"
        }
        if ((Get-Sha256 $source) -ne $capture.sha256) {
            throw "Writer artifact image for producer case '$($capture.case)' at $source has a different SHA-256 than the matrix recipe exported"
        }
        $image = Join-Path $images $capture.image
        Save-WriterImage $source $image
        if ((Get-Sha256 $image) -ne $capture.sha256) { throw "Staged image differs for writer capture $($capture.case)" }
        $cases += @{ Name = $capture.case; Origin = "writer:$($capture.scenario)" }
    }
    Copy-Item -LiteralPath $WriterCases -Destination (Join-Path $out 'writer-captures.tsv') -Force
}

# The copies Slate's copy-only writer left (#864). Each is checked against
# the SHA-256 the writer recorded before Windows sees it. A writer row that
# left no copy is still a row, so none disappears from the graded table.
if ($LabSource -and -not $WriterCases) { throw 'LabSource requires the original WriterCases' }
if ($LabSource -and (Test-InShard 'slate-write-lab-source')) {
    $receipt = Get-Content -Raw -LiteralPath "$LabSource.json" | ConvertFrom-Json
    $original = Join-Path $images 'cli-write-at-win-verify-chkdsk.img'
    if ($receipt.schema -ne 1 -or $receipt.source_case -ne 'cli-write-at-win-verify-chkdsk' -or
        $receipt.source_sha256 -ne (Get-Sha256 $original) -or
        $receipt.lab_source_sha256 -ne (Get-Sha256 $LabSource) -or
        $receipt.source_sha256 -eq $receipt.lab_source_sha256) {
        throw 'LabSource does not match its original capture and preparation receipt'
    }
    $labImage = Join-Path $images 'slate-write-lab-source.img'
    Save-WriterImage $LabSource $labImage
    if ((Get-Sha256 $labImage) -ne $receipt.lab_source_sha256) { throw 'Staged image differs for LabSource' }
    Copy-Item -LiteralPath "$LabSource.json" -Destination (Join-Path $out 'lab-source.json')
    $cases += @{ Name = 'slate-write-lab-source'; Origin = 'ntfscp-lab:cli-write-at-win-verify-chkdsk' }
}

$slateRows = @("case`timage`tsha256`twindows_verdict`twindows_exit")
$defects = @()
if ($SlateWrites) {
    $written = @(Import-Csv -LiteralPath $SlateWrites -Delimiter "`t")
    if ($written.Count -eq 0) { throw 'SlateWrites contains no Slate-written images' }
    $seen = @{}
    foreach ($write in $written) {
        if ($write.case -notmatch '^[A-Za-z0-9_-]+$' -or $seen.ContainsKey($write.case)) {
            throw "Malformed or duplicate Slate write: $($write.case)"
        }
        $seen[$write.case] = $true
        if ($write.result -ne 'written') {
            Write-Host "slate-write $($write.case) not-written result=$($write.result)"
            $slateRows += "$($write.case)`t-`t-`tnot-written`t-"
            continue
        }
        if ($write.written_sha256 -notmatch '^[0-9a-f]{64}$') { throw "Malformed Slate write: $($write.case)" }
        $source = Join-Path $SlateWriteImages "$($write.case).img"
        if (-not (Test-Path -LiteralPath $source)) { throw "Slate write $($write.case) left no copy at $source" }
        if ((Get-Sha256 $source) -ne $write.written_sha256) {
            throw "Slate write $($write.case) is not the SHA-256 its writer recorded"
        }
        $image = Join-Path $images "$($write.case).img"
        Save-WriterImage $source $image
        if ((Get-Sha256 $image) -ne $write.written_sha256) { throw "Staging changed Slate write $($write.case)" }
        $cases += @{ Name = $write.case; Origin = "slate:$($write.source)"; Slate = $true }
    }
}

if ($TrackGuestWrites) { & "$PSScriptRoot/slate-guest-writes.ps1" -Phase controls-and-inputs }

$rows = @("case`torigin`timage`tsha256`twindows_verdict`twindows_exit")
foreach ($case in $cases) {
    $image = Join-Path $images "$($case.Name).img"
    $digest = Get-Sha256 $image
    $gradeVhd = Join-Path $scratch "$($case.Name)-chkdsk.vhd"
    $readVhd = Join-Path $scratch "$($case.Name)-read.vhd"
    $manifestPath = Join-Path $manifests "$($case.Name).json"
    $allocationPath = Join-Path $allocations "$($case.Name).json"
    $aclPath = Join-Path $acls "$($case.Name).json"
    if ((Test-Path -LiteralPath $gradeVhd) -or (Test-Path -LiteralPath $readVhd)) {
        throw "Stale scratch wrapper for $($case.Name); use a fresh OutDir"
    }
    foreach ($path in $manifestPath, $allocationPath, $aclPath) {
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force -ErrorAction Stop }
    }
    $attempt = [guid]::NewGuid().ToString()
    $diag = Join-Path $out "chkdsk\$($case.Name)\$attempt"

    # A child process: win-chkdsk ends with `exit`, and its status is the
    # verdict under -VerdictShape Clean.
    & pwsh -NoProfile -File $winChkdsk -ImagePath $image -ScratchVhd $gradeVhd `
        -ExpectedImageSha256 $digest -Modes readonly -Diag $diag
    $gradeExit = $LASTEXITCODE
    if ($TrackGuestWrites) { & "$PSScriptRoot/slate-guest-writes.ps1" -Phase "$($case.Name)-chkdsk" }
    $verdictFile = Join-Path $diag 'verdict.json'
    $exitFile = Join-Path $diag 'chkdsk-readonly-exit.txt'
    if (-not (Test-Path -LiteralPath $verdictFile -PathType Leaf) -or
        -not (Test-Path -LiteralPath $exitFile -PathType Leaf) -or
        (Test-Path -LiteralPath $gradeVhd)) {
        throw "No completed chkdsk verdict for $($case.Name) in $diag (win-chkdsk exit $gradeExit)"
    }
    $completed = Get-Content -LiteralPath $verdictFile -Raw | ConvertFrom-Json
    $chkdskExit = 0
    if (-not [int]::TryParse((Get-Content -LiteralPath $exitFile -Raw).Trim(), [ref]$chkdskExit)) {
        throw "Invalid completed chkdsk verdict for $($case.Name) in $diag"
    }
    $passed = $chkdskExit -eq 0
    $expectedState = if ($passed) { 'scanned' } else { 'failed' }
    if ($completed.verdict_shape -ne 'clean' -or
        $completed.passed -isnot [bool] -or $completed.passed -ne $passed -or
        $completed.modes.readonly.exit -ne $chkdskExit -or $completed.exits.readonly -ne $chkdskExit -or
        $completed.modes.readonly.state -ne $expectedState -or $gradeExit -ne [int](-not $passed)) {
        throw "Inconsistent completed chkdsk verdict for $($case.Name) in $diag (win-chkdsk exit $gradeExit)"
    }
    if ((Get-Sha256 $image) -ne $digest) { throw "$($case.Name) changed while Windows graded its copy" }

    # A Slate-written copy Windows rejected is never mounted.
    if (-not $case.Slate -or $passed) {
        # Windows reads a separate wrapper. Never sync its mount-time changes
        # into the original image that Slate will inspect (#856).
        $capture = $null
        try {
            $capture = Invoke-FixturePhase "$($case.Name)-windows-read" -PhaseTimeoutSeconds 600 {
                $readDiag = Join-Path $out "windows-read-diag\$($case.Name)\$attempt"
                New-Item -ItemType Directory -Force -Path $readDiag | Out-Null
                $state = Initialize-VhdFromImg -ImagePath $image -Diag $readDiag `
                    -ScratchVhd $readVhd -ExpectedImageSha256 $digest
                $letter = Mount-VhdAndGetLetter -Vhd $state.Vhd
                # One mount, so the names, clusters and descriptors are the same state (#875, #876).
                @{
                    Read = Get-SlateWindowsManifest -Root "${letter}:\" -Case $case.Name -ImageSha256 $digest
                    Allocation = Get-SlateWindowsAllocation -Root "${letter}:\" -Case $case.Name -ImageSha256 $digest
                    Acl = Get-SlateWindowsAcl -Root "${letter}:\" -Case $case.Name -ImageSha256 $digest
                }
            }
        } finally {
            # Bound and verify cleanup; a leaked mount is a failure, including
            # when enumeration or hashing failed. The helper never syncs back.
            Invoke-FixturePhase "$($case.Name)-read-cleanup" -PhaseTimeoutSeconds 180 {
                if ($capture -and -not (Test-Path -LiteralPath $readVhd -PathType Leaf)) {
                    throw "Windows read wrapper disappeared before detach: $readVhd"
                }
                Remove-DisposableVhd $readVhd
            }
        }
        if ($TrackGuestWrites) { & "$PSScriptRoot/slate-guest-writes.ps1" -Phase "$($case.Name)-windows-read" }
        if ((Get-Sha256 $image) -ne $digest) { throw "$($case.Name) changed during Windows read capture" }
        [IO.File]::WriteAllText($allocationPath, ($capture.Allocation | ConvertTo-Json -Depth 10),
            [Text.UTF8Encoding]::new($false))
        [IO.File]::WriteAllText($aclPath, ($capture.Acl | ConvertTo-Json -Depth 10),
            [Text.UTF8Encoding]::new($false))
        [IO.File]::WriteAllText($manifestPath, ($capture.Read | ConvertTo-Json -Depth 10),
            [Text.UTF8Encoding]::new($false))
        if ($case.Name -eq 'slate-write-lab-source') {
            $originalManifest = Get-Content -Raw -LiteralPath (Join-Path $manifests 'cli-write-at-win-verify-chkdsk.json') | ConvertFrom-Json
            $originalEntries = ConvertTo-Json -InputObject @($originalManifest.entries) -Depth 10 -Compress
            $labEntries = ConvertTo-Json -InputObject @($capture.Read.entries) -Depth 10 -Compress
            if (-not $passed -or $originalEntries -ne $labEntries) {
                throw 'LabSource is not clean or changed the user namespace and stream bytes Windows observed'
            }
        }
    }

    if ($case.Slate) {
        $verdict = if ($passed) { 'accepted' } else { 'slate-defect' }
        if (-not $passed) { $defects += $case.Name }
        Write-Host "slate-write $($case.Name) $digest chkdsk=$verdict exit=$chkdskExit"
        $slateRows += "$($case.Name)`t$($case.Name).img`t$digest`t$verdict`t$chkdskExit"
        continue
    }
    $verdict = if ($passed) { 'clean' } else { 'not-clean' }
    Write-Host "slate-oracle-case $($case.Name) $($case.Origin) $digest chkdsk=$verdict exit=$chkdskExit"
    $rows += "$($case.Name)`t$($case.Origin)`t$($case.Name).img`t$digest`t$verdict`t$chkdskExit"
}

# LF line ends: the tables are read by bash on Linux.
if ($SlateWrites) {
    if ($slateRows.Count - 1 -ne $written.Count) {
        throw "Graded $($slateRows.Count - 1) Slate-written images, but the writer table has $($written.Count) rows"
    }
    [System.IO.File]::WriteAllText($table, (($slateRows -join "`n") + "`n"),
        (New-Object System.Text.UTF8Encoding($false)))
    # A rejected copy is the writer's defect, not a failure of this run.
    $summary = @('### Windows grades of Slate-written copies', '',
        "$($written.Count) writer rows, $($defects.Count) Slate writer defect(s); table in slate-writes-graded.tsv.")
    foreach ($name in $defects) {
        $summary += "- Slate writer defect: ``$name`` was rejected by read-only chkdsk; its image and chkdsk log are kept in the artifact."
    }
    $summary | ForEach-Object { Write-Host $_ }
    if ($env:GITHUB_STEP_SUMMARY) { Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value $summary }
} else {
    [System.IO.File]::WriteAllText($table, (($rows -join "`n") + "`n"),
        (New-Object System.Text.UTF8Encoding($false)))
    [System.IO.File]::WriteAllText((Join-Path $out 'case-order.txt'), (($order -join "`n") + "`n"),
        (New-Object System.Text.UTF8Encoding($false)))
}
