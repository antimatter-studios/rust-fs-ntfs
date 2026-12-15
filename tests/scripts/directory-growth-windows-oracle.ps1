# Grade the same #1585 directory images that ntfs-3g read on Linux.
param(
    [Parameter(Mandatory=$true)] [string]$Capture
)

$ErrorActionPreference = 'Stop'
$harness = Join-Path $PSScriptRoot '../../scripts/fs-windows-test-harness'
. (Join-Path $harness '_lib.ps1')

$capturePath = (Resolve-Path -LiteralPath $Capture).Path
$failed = @()
$directories = [ordered]@{
    'grown' = 'd'
    'collapsed' = 'd'
    'single-directory' = 'c'
    'full-base-record' = 'd' * 180
}
foreach ($stage in $directories.Keys) {
    $image = Join-Path $capturePath "$stage.img"
    $digest = (Get-Content -LiteralPath (Join-Path $capturePath "$stage.sha256") -Raw).Trim()
    $rows = @(Import-Csv -LiteralPath (Join-Path $capturePath "$stage.tsv") -Delimiter "`t" -Header Name,Length,Sha256)
    if ($rows.Count -eq 0) { throw "$stage has no expected files" }

    $diag = Join-Path $capturePath $stage
    New-Item -ItemType Directory -Path $diag -Force | Out-Null
    pwsh -NoProfile -File (Join-Path $harness 'win-chkdsk.ps1') `
        -ImagePath $image -Diag (Join-Path $diag 'chkdsk') -Modes readonly -VerdictShape Clean `
        -ScratchVhd (Join-Path $diag 'chkdsk.vhd') -ExpectedImageSha256 $digest
    if ($LASTEXITCODE -ne 0) { $failed += "$stage chkdsk" }

    # Mount a fresh disposable copy, so enumeration grades the same bytes
    # even if Windows changed anything in the other wrapper while mounting.
    $vhd = Join-Path $diag 'listing.vhd'
    try {
        $state = Initialize-VhdFromImg -ImagePath $image -Diag $diag `
            -ScratchVhd $vhd -ExpectedImageSha256 $digest
        $letter = Mount-VhdAndGetLetter -Vhd $state.Vhd
        $entries = @(Get-ChildItem -LiteralPath "${letter}:\$($directories[$stage])" -Force)
        $actual = @(
            foreach ($entry in $entries) {
                if ($entry.PSIsContainer) { throw "$($entry.FullName) is a directory" }
                $hash = (Get-FileHash -LiteralPath $entry.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
                [pscustomobject]@{ Name = $entry.Name; Length = "$($entry.Length)"; Sha256 = $hash }
            }
        )
        $actual | Export-Csv -LiteralPath (Join-Path $diag 'listing.tsv') -Delimiter "`t" -NoTypeInformation
        if ($actual.Count -ne $rows.Count) {
            throw "$stage lists $($actual.Count) files, expected $($rows.Count)"
        }
        $diff = @(Compare-Object -ReferenceObject $rows -DifferenceObject $actual -Property Name,Length,Sha256 -CaseSensitive)
        if ($diff.Count) {
            $diff | Export-Csv -LiteralPath (Join-Path $diag 'listing-diff.tsv') -Delimiter "`t" -NoTypeInformation
            throw "$stage listing or file hashes disagree. See listing-diff.tsv."
        }
        Write-Output "Windows verified $($actual.Count) names and file hashes in $stage"
    } catch {
        $failed += "$stage listing"
        $_.Exception.Message | Set-Content -LiteralPath (Join-Path $diag 'listing-error.txt')
    } finally {
        Dismount-VhdAndCleanup -Vhd $vhd -ImagePath $image -PreserveSource $true
    }
}
if ($failed.Count) { throw "Windows directory growth oracle failed: $($failed -join ', ')" }
