$ErrorActionPreference = 'Stop'
$root = Resolve-Path "$PSScriptRoot/../.."
$lib = "$root/scripts/fs-windows-test-harness/_lib.ps1"
. $lib

# Model virtual sectors in a flat file for lifecycle assertions.
function Get-DynamicVhdPartitionHash {
    param([string]$Vhd, [long]$Offset, [long]$Length)
    if ($script:attached) { throw 'Partition hash ran while attached' }
    $stream = [IO.File]::OpenRead($Vhd)
    try {
        $stream.Position = $Offset
        Get-SlateStreamHash -Stream $stream -Length $Length -Description $Vhd
    } finally { $stream.Dispose() }
}

function Write-DynamicVhdPartition {
    param([string]$ImagePath, [string]$Vhd, [long]$Offset)
    if ($script:attached) { throw 'Partition write ran while attached' }
    Write-VhdPartitionFromImage -ImagePath $ImagePath -Destination $Vhd -Offset $Offset -SectorSize 1
}

$dir = Join-Path ([IO.Path]::GetTempPath()) ("slate-disposable-vhd-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $dir | Out-Null
try {
    $image = Join-Path $dir 'source.img'
    $wrapper = Join-Path $dir 'wrapper.vhd'
    $diag = Join-Path $dir 'diag'
    $bytes = [byte[]]::new(1MB + 513)
    $bytes[0] = 17
    $bytes[$bytes.Length - 1] = 29
    [IO.File]::WriteAllBytes($image, $bytes)
    $expected = (Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash

    $stream = [IO.File]::Create($wrapper)
    try {
        $stream.Seek(4096, [IO.SeekOrigin]::Begin) | Out-Null
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.WriteByte(42)
    } finally { $stream.Dispose() }
    if ((Get-DynamicVhdPartitionHash -Vhd $wrapper -Offset 4096 -Length $bytes.Length) -ne $expected) {
        throw 'Wrapper partition hash differs from the original image hash'
    }
    if ((Get-DynamicVhdPartitionHash -Vhd $wrapper -Offset 4095 -Length $bytes.Length) -eq $expected) {
        throw 'Wrapper partition hash accepted the wrong offset'
    }
    try {
        Get-DynamicVhdPartitionHash -Vhd $wrapper -Offset 4096 -Length ($bytes.Length + 2)
        throw 'Wrapper partition hash accepted an unexpected EOF'
    } catch {
        if ($_ -notlike '*short read*') { throw }
    }

    # A stale scratch path must fail before touching any Windows disk command.
    try {
        Initialize-VhdFromImg -ImagePath $image -Diag $diag -ScratchVhd $wrapper -ExpectedImageSha256 $expected
        throw 'Initialization accepted a stale disposable wrapper'
    } catch {
        if ($_ -notlike '*already exists*') { throw }
    }

    $script:queries = @()
    $script:detaches = @()
    $script:syncAttempted = $false
    $script:attached = $true
    $script:detachBehavior = 'stays-attached'
    function Get-DiskImage {
        [CmdletBinding()]
        param([string]$ImagePath)
        $script:queries += $ImagePath
        [pscustomobject]@{ ImagePath = $ImagePath; Attached = $script:attached }
    }
    function Dismount-DiskImage {
        [CmdletBinding()]
        param([Parameter(ValueFromPipelineByPropertyName=$true)] [string]$ImagePath)
        process { $script:detaches += $ImagePath }
    }
    function Dismount-ScratchVhd {
        param([string]$Vhd, [int]$TimeoutSeconds)
        if ($TimeoutSeconds -le 0 -or $TimeoutSeconds -gt 120) { throw 'Detach must have a deadline' }
        $script:detaches += $Vhd
        if ($script:detachBehavior -eq 'detached') { $script:attached = $false }
    }
    function Sync-VhdToImg { $script:syncAttempted = $true }
    try {
        Dismount-VhdAndCleanup -Vhd $wrapper -ImagePath $image -PreserveSource $true
        throw 'Cleanup claimed success with the wrapper still attached'
    } catch {
        if ($_ -notlike '*remains attached*') { throw }
    }
    if (-not (Test-Path -LiteralPath $wrapper)) { throw 'Cleanup deleted an attached wrapper' }
    $script:detachBehavior = 'detached'
    $script:detaches = @()
    $script:queries = @()
    Dismount-VhdAndCleanup -Vhd $wrapper -ImagePath $image -PreserveSource $true
    if ($script:syncAttempted) { throw 'Disposable cleanup tried to sync the source' }
    if ($script:queries.Count -ne 2 -or @($script:queries | Where-Object { $_ -ne $wrapper }).Count) {
        throw "Disposable cleanup queried the wrong paths: $($script:queries -join ', ')"
    }
    if ($script:detaches.Count -ne 1 -or $script:detaches[0] -ne $wrapper) {
        throw "Disposable cleanup detached the wrong paths: $($script:detaches -join ', ')"
    }
    if ((Test-Path -LiteralPath $wrapper) -or
        (Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash -ne $expected) {
        throw 'Disposable cleanup must remove only the wrapper and preserve the source bytes'
    }

    # GPT setup attaches a blank carrier. Once the image has been written
    # the checks must see verified bytes before any filesystem mount.
    New-Item -ItemType Directory -Path $diag | Out-Null
    function rust-img-vhd {
        if ($args[-1] -ne 'dynamic') { throw 'Disposable wrapper must use a dynamic VHD' }
        $carrier = [IO.File]::Create($args[1])
        try { $carrier.SetLength(4MB) } finally { $carrier.Dispose() }
        $global:LASTEXITCODE = 0
    }
    function fsutil {}
    function Mount-DiskImage {
        param([string]$ImagePath, [switch]$PassThru)
        $probe = [IO.File]::OpenRead($ImagePath)
        try {
            $probe.Position = 4096
            if ($probe.ReadByte() -ne 0) { throw 'An initialized payload was attached before verification' }
        } finally { $probe.Dispose() }
        $script:attached = $true
        @{ Number = 7 }
    }
    function Start-Sleep {}
    function Initialize-Disk {}
    function Get-Disk { @{ Number = 7; PhysicalSectorSize = 512 } }
    function New-Partition { @{ Offset = 4096; Size = 2MB } }
    function Set-Disk { throw 'The verified wrapper should receive its image while detached' }
    foreach ($phase in 'chkdsk', 'read') {
        $path = Join-Path $dir "$phase.vhd"
        $state = Initialize-VhdFromImg -ImagePath $image -Diag $diag -ScratchVhd $path -ExpectedImageSha256 $expected
        if ($state.Vhd -ne $path -or $script:attached -or
            (Get-DynamicVhdPartitionHash -Vhd $path -Offset 4096 -Length $bytes.Length) -ne $expected) {
            throw "$phase did not return an independently verified, detached wrapper"
        }
    }
    try {
        Initialize-VhdFromImg -ImagePath $image -Diag $diag -ScratchVhd (Join-Path $dir 'bad.vhd') `
            -ExpectedImageSha256 ('0' * 64)
        throw 'Initialization accepted a mismatched wrapper hash'
    } catch {
        if ($_ -notlike '*differs from source*') { throw }
    }
    if ((Get-Content -Raw -LiteralPath $lib) -match '::ToHexString\(') {
        throw 'Windows PowerShell 5.1 cannot call Convert.ToHexString'
    }
    Write-Host 'slate-disposable-vhd: all checks passed'
} finally {
    Remove-Item -LiteralPath $dir -Recurse -Force
}
