$ErrorActionPreference = 'Stop'
$root = Resolve-Path "$PSScriptRoot/../.."
$dir = Join-Path ([IO.Path]::GetTempPath()) ("slate-grade-attempt-" + [guid]::NewGuid())
$inputs = Join-Path $dir 'input'
$out = Join-Path $dir 'out'
$oldDiag = Join-Path $out 'chkdsk/test-case'
$grade = Join-Path $out 'slate-writes-graded.tsv'
$originalSummary = $env:GITHUB_STEP_SUMMARY
Remove-Item Env:GITHUB_STEP_SUMMARY -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path $inputs, $oldDiag | Out-Null
try {
    $image = Join-Path $inputs 'test-case.img'
    [IO.File]::WriteAllBytes($image, [byte[]]@(1, 2, 3))
    $mockSlateGrade = @{
        Expected = (Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash.ToLowerInvariant()
        Attempts = @()
        Result = 'failed'
    }
    $writes = Join-Path $dir 'writes.tsv'
    Set-Content -LiteralPath $writes -Value "case`tresult`twritten_sha256`tsource", "test-case`twritten`t$($mockSlateGrade.Expected)`tsource"
    Set-Content -LiteralPath (Join-Path $oldDiag 'chkdsk-readonly-exit.txt') -Value '3'
    Set-Content -LiteralPath $grade -Value 'old grade'
    $staleManifest = Join-Path $out 'windows-read/test-case.json'
    New-Item -ItemType Directory -Path (Split-Path $staleManifest) | Out-Null
    Set-Content -LiteralPath $staleManifest -Value 'old manifest'
    function pwsh {
        $diag = $args[([array]::IndexOf($args, '-Diag') + 1)]
        $mockSlateGrade.Attempts += $diag
        $global:LASTEXITCODE = 1
        if ($mockSlateGrade.Result -eq 'failed') { return }
        $digest = $args[([array]::IndexOf($args, '-ExpectedImageSha256') + 1)]
        if ($digest -ne $mockSlateGrade.Expected) { throw 'chkdsk did not receive the source digest' }
        New-Item -ItemType Directory -Path $diag | Out-Null
        Set-Content -LiteralPath (Join-Path $diag 'chkdsk-readonly-exit.txt') -Value '3'
        if ($mockSlateGrade.Result -eq 'partial') { return }
        $state = if ($mockSlateGrade.Result -eq 'mismatch') { 'scanned' } else { 'failed' }
        Set-Content -LiteralPath (Join-Path $diag 'verdict.json') -Value (
            '{"passed":false,"verdict_shape":"clean","modes":{"readonly":{"exit":3,"state":"' +
            $state + '"}},"exits":{"readonly":3}}')
    }

    foreach ($result in 'failed', 'partial', 'mismatch', 'rejected') {
        $mockSlateGrade.Result = $result
        try {
            & "$root/test-disks/build-slate-oracle-cases.ps1" -SlateWrites $writes -SlateWriteImages $inputs -OutDir $out
            if ($result -ne 'rejected') { throw 'A failed or partial attempt produced a grade' }
        } catch {
            if ($result -eq 'rejected' -or $_ -notlike '*completed chkdsk verdict*') { throw }
        }
        if ($result -ne 'rejected' -and (Test-Path -LiteralPath $grade)) {
            throw 'A stale grade table survived a failed attempt'
        }
    }
    if (@($mockSlateGrade.Attempts | Select-Object -Unique).Count -ne 4 -or $oldDiag -in $mockSlateGrade.Attempts) {
        throw 'A grading attempt reused a diagnostic directory'
    }
    if ((Get-Content -Raw -LiteralPath $grade) -notmatch "`tslate-defect`t3") {
        throw 'A completed chkdsk rejection did not produce the expected grade'
    }
    if (Test-Path -LiteralPath $staleManifest) { throw 'A prior read manifest survived a new rejection' }

    # Run the real child entry point with a fake disk and chkdsk. A failure
    # after chkdsk reports its raw exit must leave no completed verdict.
    $childDir = Join-Path $dir 'child'
    New-Item -ItemType Directory -Path $childDir | Out-Null
    Copy-Item -Path "$root/scripts/fs-windows-test-harness/win-chkdsk.ps1",
        "$root/scripts/fs-windows-test-harness/_chkdsk-verdict.ps1" -Destination $childDir
    Set-Content -LiteralPath (Join-Path $childDir '_lib.ps1') -Value @'
function Initialize-VhdFromImg {
    param($ImagePath, $Diag, $ScratchVhd, $ExpectedImageSha256)
    if ($ExpectedImageSha256 -ne (Get-FileHash -LiteralPath $ImagePath).Hash) { throw 'Wrong pre-mount digest' }
    Set-Content -LiteralPath $ScratchVhd -Value 'scratch wrapper'
    @{ Vhd = $ScratchVhd }
}
function Mount-VhdAndGetLetter { 'Q' }
function Get-WinEvent {}
function Start-Process {
    param($RedirectStandardOutput)
    Set-Content -LiteralPath $RedirectStandardOutput -Value 'chkdsk exited with findings'
    @{ ExitCode = 3 }
}
function Dismount-VhdAndCleanup {
    param($Vhd)
    if ($Vhd -like '*stuck.vhd') { throw 'test detach failed' }
    Remove-Item -LiteralPath $Vhd
}
'@
    $shell = (Get-Process -Id $PID).Path
    foreach ($which in 'stuck', 'detached') {
        $childDiag = Join-Path $dir "child-diag-$which"
        $vhd = Join-Path $dir "$which.vhd"
        $log = & $shell -NoProfile -File (Join-Path $childDir 'win-chkdsk.ps1') -ImagePath $image `
            -ScratchVhd $vhd -ExpectedImageSha256 $mockSlateGrade.Expected -Diag $childDiag 2>&1
        $hasVerdict = Test-Path -LiteralPath (Join-Path $childDiag 'verdict.json')
        if ($LASTEXITCODE -ne 1 -or $hasVerdict -ne ($which -eq 'detached') -or
            -not (Test-Path -LiteralPath (Join-Path $childDiag 'chkdsk-readonly-exit.txt'))) {
            throw "Unexpected result for ${which}: $log"
        }
    }
    # The commands under test end with 1 on purpose. Do not let the step inherit it.
    $global:LASTEXITCODE = 0
    Write-Host 'slate-grade-attempt: all checks passed'
} finally {
    $env:GITHUB_STEP_SUMMARY = $originalSummary
    Remove-Item -LiteralPath $dir -Recurse -Force
}
