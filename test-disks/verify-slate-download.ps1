# verify-slate-download.ps1 -- did a Slate oracle artifact arrive whole?
#
#   pwsh -File test-disks/verify-slate-download.ps1 -Kind writer-cases -Dir tmp/writer-input -DownloadPath <path>
#   pwsh -File test-disks/verify-slate-download.ps1 -Kind slate-writes -Dir tmp/slate-writes-input -DownloadPath <path>
#
# actions/download-artifact can exit zero before it has written every file
# (actions/download-artifact#454). On the Windows runners of run 47374281974
# it logged "Starting download" and nothing after, and the shards then failed
# on a missing image and on an image with the wrong bytes. So the workflow
# runs this after the download, retries the download once when it fails, and
# runs it again to stop the job.
#
# It checks every file the producer named against the SHA-256 the producer
# recorded, and throws naming the first file that is missing or different:
#
#   writer-cases  slate-writer/captures.tsv, each capture's image, and the
#                 lab source with its preparation receipt.
#   slate-writes  writes/slate-writes.tsv and each written copy.
#
# -DownloadPath is the action's download-path output. It is empty when the
# action stopped before reporting completion, which is refused whatever the
# files say.
param(
    [Parameter(Mandatory)][ValidateSet('writer-cases', 'slate-writes')][string]$Kind,
    [Parameter(Mandatory)][string]$Dir,
    [string]$DownloadPath
)
$ErrorActionPreference = 'Stop'

function Get-Sha256([string]$Path) {
    (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

function Assert-Downloaded([string]$Path, [string]$Sha256) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "The $Kind download is missing $Path"
    }
    if ((Get-Item -LiteralPath $Path).Length -eq 0) {
        throw "The $Kind download left $Path empty"
    }
    if ($Sha256 -and (Get-Sha256 $Path) -ne $Sha256) {
        throw "The $Kind download has the wrong bytes in $Path (expected SHA-256 $Sha256)"
    }
}

function Import-Manifest([string]$Path) {
    Assert-Downloaded $Path
    $rows = @(Import-Csv -LiteralPath $Path -Delimiter "`t")
    if ($rows.Count -eq 0) { throw "The $Kind download's manifest $Path names no files" }
    $rows
}

if ($Kind -eq 'writer-cases') {
    $root = Join-Path $Dir 'slate-writer'
    $checked = 0
    foreach ($capture in (Import-Manifest (Join-Path $root 'captures.tsv'))) {
        if ($capture.image -notmatch '^[A-Za-z0-9_-]+\.img$' -or $capture.sha256 -notmatch '^[0-9a-f]{64}$') {
            throw "Malformed writer capture row: $($capture.case)"
        }
        Assert-Downloaded (Join-Path (Join-Path $root 'images') $capture.image) $capture.sha256
        $checked++
    }
    $lab = Join-Path (Join-Path $root 'lab-source') 'slate-write-lab-source.img'
    Assert-Downloaded "$lab.json"
    $receipt = Get-Content -Raw -LiteralPath "$lab.json" | ConvertFrom-Json
    if ("$($receipt.lab_source_sha256)" -notmatch '^[0-9a-f]{64}$') {
        throw "The lab source receipt $lab.json records no SHA-256"
    }
    Assert-Downloaded $lab $receipt.lab_source_sha256
    $checked++
} else {
    $root = Join-Path $Dir 'writes'
    $checked = 0
    foreach ($write in (Import-Manifest (Join-Path $root 'slate-writes.tsv'))) {
        if ($write.result -ne 'written') { continue }
        if ($write.case -notmatch '^[A-Za-z0-9_-]+$' -or $write.written_sha256 -notmatch '^[0-9a-f]{64}$') {
            throw "Malformed Slate write row: $($write.case)"
        }
        Assert-Downloaded (Join-Path (Join-Path $root 'images') "$($write.case).img") $write.written_sha256
        $checked++
    }
}

if (-not $DownloadPath) {
    throw "The $Kind download exited before reporting completion (no download-path)"
}
Write-Host "verify-slate-download: $Kind has every named file with its recorded SHA-256 ($checked checked)"
