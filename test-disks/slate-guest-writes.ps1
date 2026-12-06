param(
    [Parameter(Mandatory=$true)] [string]$Phase,
    [switch]$Start
)

# PERF_COUNTER_BULK_COUNT is cumulative in the raw CIM class, despite
# the property name. Keep the disk instances from the initial sample so
# VHD devices attached during the job do not get counted a second time.
# These are guest disk bytes and include unrelated guest activity.
$state = Join-Path $env:RUNNER_TEMP "slate-writes-$env:GITHUB_RUN_ID-$env:GITHUB_RUN_ATTEMPT.json"
try {
    $previous = if (-not $Start) {
        Get-Content -Raw -LiteralPath $state -ErrorAction Stop | ConvertFrom-Json
    }
    $disks = @(Get-CimInstance -ClassName Win32_PerfRawData_PerfDisk_PhysicalDisk -ErrorAction Stop |
        Where-Object { $_.Name -match '^\d+(\s|$)' })
    if ($previous) {
        $disks = @($disks | Where-Object { $_.Name -in $previous.disks })
        if ($disks.Count -ne $previous.disks.Count) { throw 'A sampled guest disk disappeared' }
    }
    if ($disks.Count -eq 0) { throw 'No physical disk counter instances' }
    [decimal]$bytes = 0
    foreach ($disk in $disks) {
        if ($null -eq $disk.DiskWriteBytesPersec) { throw "Missing byte counter for $($disk.Name)" }
        $bytes += [decimal]$disk.DiskWriteBytesPersec
    }
    @{
        phase = $Phase
        disks = @($disks.Name)
        bytes = [string]$bytes
    } | ConvertTo-Json -Compress | Set-Content -LiteralPath $state -Encoding ascii -ErrorAction Stop

    if ($previous) {
        $delta = $bytes - [decimal]$previous.bytes
        if ($delta -lt 0) { throw 'Guest disk write counters reset' }
        Write-Host "Guest disk writes [$($previous.phase) -> $Phase] $delta bytes (raw total $bytes)"
    } else {
        Write-Host "Guest disk writes baseline [$Phase] raw total $bytes across $($disks.Name -join ', ')"
    }
} catch {
    Write-Warning "Guest disk writes [$Phase] unavailable. $($_.Exception.Message)"
}
