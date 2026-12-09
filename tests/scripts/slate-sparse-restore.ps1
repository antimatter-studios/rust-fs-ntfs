param([string]$Restore = "$PSScriptRoot/../../test-disks/restore-slate-writer.ps1")
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$dir = Join-Path ([IO.Path]::GetTempPath()) ("slate-sparse-restore-" + [guid]::NewGuid())
$source = Join-Path $dir 'source'
$images = Join-Path $source 'slate-writer/images'
New-Item -ItemType Directory -Path $images | Out-Null
try {
    $image = Join-Path $images 'test.img'
    $bytes = [byte[]]::new(8MB + 513)
    $bytes[0] = 90
    $bytes[6MB + 9] = 123
    [IO.File]::WriteAllBytes($image, $bytes)
    $receipt = Join-Path $source 'slate-writer/captures.tsv'
    Set-Content -LiteralPath $receipt -Value 'test receipt'
    $zip = Join-Path $dir 'source.zip'
    # Match the artifact's ZIP names on both PowerShell runtimes.
    $archive = [IO.Compression.ZipFile]::Open($zip, [IO.Compression.ZipArchiveMode]::Create)
    try {
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
            $archive, $image, 'slate-writer/images/test.img') | Out-Null
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
            $archive, $receipt, 'slate-writer/captures.tsv') | Out-Null
    } finally { $archive.Dispose() }

    $out = Join-Path $dir 'restored'
    & $Restore -Archive $zip -OutDir $out
    $restored = Get-Item -LiteralPath (Join-Path $out 'slate-writer/images/test.img')
    if ($restored.Length -ne $bytes.Length -or
        (Get-FileHash -LiteralPath $restored.FullName).Hash -ne (Get-FileHash -LiteralPath $image).Hash) {
        throw 'Restored image lost bytes or its trailing zero extent'
    }
    if ((Get-FileHash -LiteralPath (Join-Path $out 'slate-writer/captures.tsv')).Hash -ne
        (Get-FileHash -LiteralPath $receipt).Hash) { throw 'Restored receipt changed' }
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
        if (-not ($restored.Attributes -band [IO.FileAttributes]::SparseFile)) {
            throw 'Restored image was written densely'
        }
        # The source fits in 2 x 64 KiB sparse allocation units.
        $ranges = fsutil sparse queryrange $restored.FullName
        if ($LASTEXITCODE -ne 0 -or @($ranges | Select-String '0x[0-9a-f]+').Count -ne 2) {
            throw "Expected two allocated ranges: $ranges"
        }
    } else {
        $allocatedKiB = (du -k $restored.FullName) -split '\s+' | Select-Object -First 1
        if ([long]$allocatedKiB -gt 256) { throw 'Restored image was written densely' }
    }
    Write-Host 'slate-sparse-restore: all checks passed'
} finally {
    Remove-Item -LiteralPath $dir -Recurse -Force
}
