param(
    [Parameter(Mandatory=$true)] [string]$Archive,
    [Parameter(Mandatory=$true)] [string]$OutDir
)

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../scripts/fs-windows-test-harness/slate-blocks.ps1"
Initialize-SlateBlockReader
Add-Type -AssemblyName System.IO.Compression.FileSystem

$destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutDir)
$staging = "$destination.partial-$([guid]::NewGuid())"
if (Test-Path -LiteralPath $destination) { throw "Restore destination already exists: $destination" }

$archivePath = (Resolve-Path -LiteralPath $Archive).Path
$zip = [IO.Compression.ZipFile]::OpenRead($archivePath)
$windows = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
$buffer = [byte[]]::new(64KB)
[long]$imageBytes = 0
[long]$writtenBytes = 0
try {
    foreach ($entry in $zip.Entries) {
        $name = $entry.FullName
        # The producer's artifact has a fixed layout. Validate both the
        # directory entries and files before using their names on Windows.
        if ($name -cin @('logs/', 'slate-writer/', 'slate-writer/images/', 'slate-writer/lab-source/')) {
            continue
        }
        if ($name -cnotmatch '^(logs/slate-writer-capture\.log|slate-writer/(captures\.tsv|images/[a-z0-9][a-z0-9-]*\.img|lab-source/slate-write-lab-source\.img(\.json)?))\z') {
            throw "Unexpected writer archive entry: $name"
        }
        $path = Join-Path $staging $name
        [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path)) | Out-Null
        $source = $entry.Open()
        try {
            $sparse = $name.EndsWith('.img')
            # Reserve a new path and mark it sparse before extending it on
            # NTFS. Unix files already support holes from seeks.
            if ($sparse -and $windows) {
                [IO.File]::Open($path, [IO.FileMode]::CreateNew).Dispose()
                fsutil sparse setflag $path | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "Cannot mark writer image sparse: $path" }
                $mode = [IO.FileMode]::Open
            } else {
                $mode = [IO.FileMode]::CreateNew
            }
            $output = [IO.File]::Open($path, $mode, [IO.FileAccess]::Write, [IO.FileShare]::None)
            try {
                while (($count = [SlateBlockReader]::Read($source, $buffer, $buffer.Length)) -gt 0) {
                    if ($sparse -and -not [SlateBlockReader]::HasData($buffer, $count)) {
                        $output.Position += $count
                    } else {
                        $output.Write($buffer, 0, $count)
                        if ($sparse) { $writtenBytes += $count }
                    }
                }
                if ($output.Position -ne $entry.Length) { throw "Unexpected restored length for $name" }
                $output.SetLength($entry.Length)
                $output.Flush($true)
            } finally { $output.Dispose() }
            if ($sparse) { $imageBytes += $entry.Length }
        } finally { $source.Dispose() }
    }
    # The grader still checks each restored image against its capture or
    # lab receipt before moving it, and again against the evidence copy.
    [IO.Directory]::Move($staging, $destination)
    Write-Host "Writer image restore: $writtenBytes bytes written for $imageBytes logical image bytes"
} finally {
    $zip.Dispose()
    if ([IO.Directory]::Exists($staging)) { [IO.Directory]::Delete($staging, $true) }
}
