# slate-oracle-shards.ps1 -- which shard of the Windows grading job grades
# each Slate oracle case (#1445). Dot-sourced by build-slate-oracle-cases.ps1;
# tests/scripts/slate-oracle-shards.sh holds it to its rules.

# A map from case name to shard: every Nth case of the full order, starting at
# the shard's number, so the shards' work is as even as the case list allows.
# A case named in -Follow takes the shard of the case it names instead: the
# Slate write lab source is checked against the Windows manifest of the
# capture it was made from, so both are graded by one job.
function Get-SlateOracleShardMap {
    param(
        [string[]]$Order,
        [int]$Shards,
        [hashtable]$Follow = @{}
    )
    if ($Shards -lt 1) { throw "Shards must be at least 1, not $Shards" }
    $map = [ordered]@{}
    for ($i = 0; $i -lt $Order.Count; $i++) {
        if ($map.Contains($Order[$i])) { throw "The case order names $($Order[$i]) twice" }
        $map[$Order[$i]] = $i % $Shards
    }
    foreach ($case in $Follow.Keys) {
        $leader = $Follow[$case]
        if ($map.Contains($case) -and $map.Contains($leader)) { $map[$case] = $map[$leader] }
    }
    $map
}
