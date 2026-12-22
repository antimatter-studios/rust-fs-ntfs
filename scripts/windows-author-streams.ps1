# windows-author-streams.ps1 -- have Windows' own NTFS driver write named
# streams into a volume image, for tests/cli/test-streams.sh.
#
# On Linux and macOS that test has ntfscp write them: a writer that is not
# this driver. ntfs-3g has no Windows build, and Windows is the reference, so
# there Windows writes them. The image becomes the one partition of a fixed
# VHD (the raw disk, then a 512-byte footer), Windows mounts it, each stream
# is written through the file system, and the partition is copied back over
# the image once Windows has let go of it.
#
# Usage: windows-author-streams.ps1 -Image IMG -File NAME -From DIR -Streams a,b
# Writes DIR\a to IMG's \NAME:a, and prints "authored a" for each.
param(
    [Parameter(Mandatory)][string]$Image,
    [Parameter(Mandatory)][string]$File,
    [Parameter(Mandatory)][string]$From,
    [Parameter(Mandatory)][string]$Streams
)
$ErrorActionPreference = 'Stop'
$offset = 1MB
$volume = [IO.File]::ReadAllBytes($Image)
$size = [long]$offset + $volume.Length + 1MB

# The disk: an MBR with one NTFS partition at 1 MiB.
$disk = [byte[]]::new($size + 512)
$disk[0x1BE + 4] = 0x07
[BitConverter]::GetBytes([uint32]($offset / 512)).CopyTo($disk, 0x1BE + 8)
[BitConverter]::GetBytes([uint32]($volume.Length / 512)).CopyTo($disk, 0x1BE + 12)
[BitConverter]::GetBytes([uint32](Get-Random -Minimum 1 -Maximum 2147483647)).CopyTo($disk, 0x1B8)
$disk[510] = 0x55
$disk[511] = 0xAA
$volume.CopyTo($disk, $offset)

# The footer. Every number in it is big-endian.
function Set-Footer([int]$At, [byte[]]$Bytes) { $Bytes.CopyTo($disk, $size + $At) }
function BigEndian([byte[]]$Bytes) { [Array]::Reverse($Bytes); , $Bytes }
$sectors = $size / 512
$perTrack = 17
$tracks = [math]::Floor($sectors / 17)
$heads = [math]::Max(4, [math]::Floor(($tracks + 1023) / 1024))
if ($tracks -ge $heads * 1024 -or $heads -gt 16) { $perTrack = 31; $heads = 16; $tracks = [math]::Floor($sectors / 31) }
if ($tracks -ge $heads * 1024) { $perTrack = 63; $heads = 16; $tracks = [math]::Floor($sectors / 63) }
Set-Footer 0 ([Text.Encoding]::ASCII.GetBytes('conectix'))
Set-Footer 8 (BigEndian ([BitConverter]::GetBytes([uint32]2)))
Set-Footer 12 (BigEndian ([BitConverter]::GetBytes([uint32]0x00010000)))
Set-Footer 16 (BigEndian ([BitConverter]::GetBytes([long]-1)))
Set-Footer 28 ([Text.Encoding]::ASCII.GetBytes('win '))
Set-Footer 32 (BigEndian ([BitConverter]::GetBytes([uint32]0x000A0000)))
Set-Footer 36 ([Text.Encoding]::ASCII.GetBytes('Wi2k'))
Set-Footer 40 (BigEndian ([BitConverter]::GetBytes([long]$size)))
Set-Footer 48 (BigEndian ([BitConverter]::GetBytes([long]$size)))
Set-Footer 56 (BigEndian ([BitConverter]::GetBytes([uint16][math]::Floor($tracks / $heads))))
Set-Footer 58 ([byte[]]@($heads, $perTrack))
Set-Footer 60 (BigEndian ([BitConverter]::GetBytes([uint32]2)))
Set-Footer 68 ([Guid]::NewGuid().ToByteArray())
$sum = [long]0
for ($i = 0; $i -lt 512; $i++) { $sum += $disk[$size + $i] }
Set-Footer 64 (BigEndian ([BitConverter]::GetBytes([uint32](4294967295 - $sum))))

$vhd = "$Image.vhd"
[IO.File]::WriteAllBytes($vhd, $disk)
$vhd = (Resolve-Path -LiteralPath $vhd).ProviderPath
try {
    $number = (Mount-DiskImage -ImagePath $vhd -PassThru | Get-DiskImage).Number
    $partition = $null
    for ($try = 0; $try -lt 30 -and -not $partition; $try++) {
        $partition = Get-Partition -DiskNumber $number -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $partition) { Start-Sleep -Seconds 1 }
    }
    if (-not $partition) { throw "Windows found no partition on disk $number" }
    if (-not ([int][char]$partition.DriveLetter)) {
        $partition | Add-PartitionAccessPath -AssignDriveLetter
        $partition = Get-Partition -DiskNumber $number | Select-Object -First 1
    }
    $letter = $partition.DriveLetter
    $target = "${letter}:\$File"
    if (-not (Test-Path -LiteralPath $target)) { throw "Windows does not see \$File on the volume" }
    foreach ($name in $Streams.Split(',')) {
        [IO.File]::WriteAllBytes("${target}:$name", [IO.File]::ReadAllBytes((Join-Path $From $name)))
        Write-Output "authored $name"
    }
    Write-VolumeCache -DriveLetter $letter
} finally {
    Dismount-DiskImage -ImagePath $vhd | Out-Null
}

$back = [IO.File]::ReadAllBytes($vhd)
$changed = [byte[]]::new($volume.Length)
[Array]::Copy($back, $offset, $changed, 0, $volume.Length)
[IO.File]::WriteAllBytes($Image, $changed)
Remove-Item -LiteralPath $vhd
