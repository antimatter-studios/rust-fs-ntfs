$ErrorActionPreference = 'Stop'
$root = Resolve-Path "$PSScriptRoot/../.."
. "$root/scripts/fs-windows-test-harness/_lib.ps1"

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
    if ((Get-FixedVhdPartitionHash -Vhd $wrapper -Offset 4096 -Length $bytes.Length) -ne $expected) {
        throw 'Wrapper partition hash differs from the original image hash'
    }
    if ((Get-FixedVhdPartitionHash -Vhd $wrapper -Offset 4095 -Length $bytes.Length) -eq $expected) {
        throw 'Wrapper partition hash accepted the wrong offset'
    }
    try {
        Get-FixedVhdPartitionHash -Vhd $wrapper -Offset 4096 -Length ($bytes.Length + 2)
        throw 'Wrapper partition hash accepted an unexpected EOF'
    } catch {
        if ($_ -notlike '*short read*') { throw }
    }

    # A stale scratch path must fail before touching any Windows disk command.
    try {
        Initialize-VhdFromImg -ImagePath $image -Diag $diag -ScratchVhd $wrapper
        throw 'Initialization accepted a stale disposable wrapper'
    } catch {
        if ($_ -notlike '*already exists*') { throw }
    }

    $script:queries = @()
    $script:detaches = @()
    $script:syncAttempted = $false
    function Get-DiskImage {
        [CmdletBinding()]
        param([string]$ImagePath)
        $script:queries += $ImagePath
        [pscustomobject]@{ ImagePath = $ImagePath; Attached = $true }
    }
    function Dismount-DiskImage {
        [CmdletBinding()]
        param([Parameter(ValueFromPipelineByPropertyName=$true)] [string]$ImagePath)
        process { $script:detaches += $ImagePath }
    }
    function Sync-VhdToImg { $script:syncAttempted = $true }
    Dismount-VhdAndCleanup -Vhd $wrapper -ImagePath $image -PreserveSource $true
    if ($script:syncAttempted) { throw 'Disposable cleanup tried to sync the source' }
    if ($script:queries.Count -ne 1 -or $script:queries[0] -ne $wrapper) {
        throw "Disposable cleanup queried the wrong paths: $($script:queries -join ', ')"
    }
    if ($script:detaches.Count -ne 1 -or $script:detaches[0] -ne $wrapper) {
        throw "Disposable cleanup detached the wrong paths: $($script:detaches -join ', ')"
    }
    if ((Test-Path -LiteralPath $wrapper) -or
        (Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash -ne $expected) {
        throw 'Disposable cleanup must remove only the wrapper and preserve the source bytes'
    }
    Write-Host 'slate-disposable-vhd: all checks passed'
} finally {
    Remove-Item -LiteralPath $dir -Recurse -Force
}
