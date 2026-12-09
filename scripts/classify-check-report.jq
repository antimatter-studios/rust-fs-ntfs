# Input is jq --stream output. Keep only the first logfile finding and
# the first three remaining findings, flushing each finding at its end.
def finish_finding:
    if .finding.kind == "logfile" then
        if .log == null then .log = .finding else . end
    elif .finding.kind == "dirty" or (.remaining | length) == 3 then .
    else
        .finding as $finding
        | .remaining += [
            (if $finding.record then "record \($finding.record): " else "" end)
            + ($finding.why // $finding.kind)
        ]
    end
    | .finding = {};

reduce inputs as $event (
    {state: "unreadable", log: null, error: null, remaining: [], finding: {}};
    $event[0] as $path
    | if ($event | length) == 2 then
        if $path == ["logfile"] then .state = ($event[1] // "unreadable")
        elif $path == ["error"] then .error = $event[1]
        elif $path[0] == "findings" and ($path | length) == 3
            and ($path[2] | IN("kind", "record", "why", "repaired", "replayed"))
        then .finding[$path[2]] = $event[1]
        else . end
    elif $path[0] == "findings" and ($path | length) == 3 then finish_finding
    else . end
)
| del(.finding)
