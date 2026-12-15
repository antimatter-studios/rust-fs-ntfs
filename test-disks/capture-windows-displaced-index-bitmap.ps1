# Windows harness entry point for STRUCT-02 (#1585).
# Grade the collected results with grade-windows-displaced-index-bitmap.py.
$ErrorActionPreference = 'Stop'
$results = $env:FSWTH_RESULTS
if (-not $results) { throw 'Run this script as a Windows harness entry point' }
$vhd = Join-Path $results 'windows-directory.vhd'
$diskpartScript = Join-Path $PSScriptRoot 'diskpart.txt'
function Invoke-FixtureDiskpart([string[]]$Commands) {
    $Commands | Set-Content -LiteralPath $diskpartScript -Encoding ascii
    & diskpart /s $diskpartScript
    if ($LASTEXITCODE -ne 0) { throw "diskpart exited $LASTEXITCODE" }
}

Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

public static class WideDirectory
{
    public static void Populate(string directory, int count)
    {
        Directory.CreateDirectory(directory);
        string suffix = new string('x', 210);
        // Spread the inserts across the key space, with gcd(7919, 55000) = 1.
        for (int i = 0; i < count; i++) {
            int number = i * 7919 % count;
            string name = (number % 2 == 0 ? "f_" : "F_") + number.ToString("D5") + "_" + suffix;
            File.WriteAllBytes(Path.Combine(directory, name), Encoding.ASCII.GetBytes("Windows NTFS fixture " + number + "\n"));
            if ((i + 1) % 5000 == 0) Console.WriteLine("Created " + (i + 1) + " files");
        }
    }

    public static int Capture(string directory, string manifest)
    {
        int count = 0;
        using (var sha256 = SHA256.Create())
        using (var writer = new StreamWriter(manifest, false, new UTF8Encoding(false))) {
            foreach (string path in Directory.EnumerateFiles(directory)) {
                byte[] bytes = File.ReadAllBytes(path);
                byte[] hash = sha256.ComputeHash(bytes);
                writer.WriteLine(Path.GetFileName(path) + "\t" + bytes.Length + "\t" +
                    BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant());
                count++;
            }
        }
        return count;
    }
}
'@

$build = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
Write-Output "Windows build $($build.CurrentBuild).$($build.UBR)"
$select = "select vdisk file=`"$vhd`""
$count = 55000
try {
    Invoke-FixtureDiskpart @(
        "create vdisk file=`"$vhd`" maximum=512 type=fixed",
        $select,
        'attach vdisk',
        'convert mbr',
        'create partition primary',
        'format fs=ntfs unit=4096 quick label=WIDEDIR',
        'assign letter=W'
    )
    $partition = Get-Partition -DriveLetter W
    "offset=$($partition.Offset)`nsize=$($partition.Size)" |
        Set-Content -LiteralPath (Join-Path $results 'partition.txt') -Encoding ascii
    fsutil fsinfo ntfsinfo W: | Set-Content -LiteralPath (Join-Path $results 'ntfsinfo.txt')
    if ($LASTEXITCODE -ne 0) { throw "fsutil ntfsinfo exited $LASTEXITCODE" }
    [WideDirectory]::Populate('W:\wide', $count)
} finally {
    Invoke-FixtureDiskpart @($select, 'detach vdisk')
}

(Get-FileHash -LiteralPath $vhd -Algorithm SHA256).Hash.ToLowerInvariant() |
    Set-Content -LiteralPath (Join-Path $results 'windows-directory.sha256') -Encoding ascii
try {
    Invoke-FixtureDiskpart @($select, 'attach vdisk readonly', 'select partition 1', 'assign letter=W')
    $actual = [WideDirectory]::Capture('W:\wide', (Join-Path $results 'windows-directory.tsv'))
    if ($actual -ne $count) { throw "Windows listed $actual files, expected $count" }
    Write-Output "Windows verified $actual listings, lengths and SHA-256 hashes"
    & chkdsk W: | Tee-Object -FilePath (Join-Path $results 'chkdsk-readonly.txt')
    if ($LASTEXITCODE -ne 0) { throw "Read-only chkdsk exited $LASTEXITCODE" }
} finally {
    Invoke-FixtureDiskpart @($select, 'detach vdisk')
}
