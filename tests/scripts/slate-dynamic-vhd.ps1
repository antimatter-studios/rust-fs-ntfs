$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../../scripts/fs-windows-test-harness/_lib.ps1"

$dir = Join-Path ([IO.Path]::GetTempPath()) ("slate dynamic vhd " + [guid]::NewGuid())
New-Item -ItemType Directory -Path $dir | Out-Null
try {
    $vhd = Join-Path $dir 'wrapper.vhd'
    $source = Join-Path $dir 'source.img'
    # The first and fourth virtual blocks contain data, with whole absent
    # blocks between them. The 1 MiB GPT offset splits the first block,
    # and the logical image ends with a partial zero block.
    $offset = 1MB
    $bytes = [byte[]]::new(10MB + 513)
    $bytes[0] = 17
    $bytes[5MB + 123] = 231
    [IO.File]::WriteAllBytes($source, $bytes)
    $expected = (Get-FileHash -LiteralPath $source).Hash

    & rust-img-vhd img $vhd create 80MB --type dynamic --block-size $script:SlateVhdBlockSize | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Cannot create dynamic test VHD' }
    Write-DynamicVhdPartition -ImagePath $source -Vhd $vhd -Offset $offset
    if ((Get-Item -LiteralPath $vhd).Length -ge 5MB) {
        throw 'Zero blocks were allocated in the dynamic VHD'
    }
    if ((Get-DynamicVhdPartitionHash -Vhd $vhd -Offset $offset -Length $bytes.Length) -ne $expected) {
        throw 'Detached virtual partition lost bytes, including zero extents'
    }
    if ((Get-DynamicVhdPartitionHash -Vhd $vhd -Offset ($offset + 1) -Length $bytes.Length) -eq $expected) {
        throw 'Detached virtual partition hash accepted the wrong offset'
    }
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
        try {
            $mounted = Mount-DiskImage -ImagePath $vhd -Access ReadOnly -PassThru
            if (-not $mounted.Attached) { throw 'Windows did not attach the dynamic wrapper' }
        } finally { Remove-DisposableVhd $vhd }
    }
    Write-Host 'slate-dynamic-vhd: all checks passed'
} finally {
    Remove-Item -LiteralPath $dir -Recurse -Force
}
