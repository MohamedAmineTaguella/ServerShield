$ErrorActionPreference = 'Stop'
$root = "$PSScriptRoot\.."
$contract = Get-Content -Raw "$root\contracts\change.json" | ConvertFrom-Json
$graph = $contract.transitions
function Assert-Design([bool]$condition, [string]$message) {
    if (!$condition) { throw $message }
}
Assert-Design ($contract.targetRecoverySeconds -eq 60 -and $contract.proposedConfirmSeconds -eq 50) 'Review the timing budget'
$states = @('idle','review','authorized','validated','pending','armed','checking','waiting','committed')
$actions = @('preview','authorize','validate','persistBackupAndPending','verifyTimer','apply','verify','confirmBeforeDeadline')
for ($i=0; $i -lt $actions.Count; $i++) {
    $source = $states[$i]
    $action = $actions[$i]
    Assert-Design ($graph.$source.$action -ceq $states[$i+1]) "Missing $source -> $action"
}
$all = $states + @('restoring','restored','locked')
Assert-Design (@($graph.psobject.Properties).Count -eq $all.Count) 'Unexpected state count'
foreach ($source in $all) {
    Assert-Design ($null -ne $graph.$source) "Missing state $source"
    foreach ($edge in $graph.$source.psobject.Properties) {
        $i = [array]::IndexOf($states,$source)
        $forward = $i -ge 0 -and $i -lt $actions.Count -and $edge.Name -ceq $actions[$i]
        $cancel = $source -in @('review','authorized','validated') -and $edge.Name -eq 'cancel' -and $edge.Value -eq 'idle'
        $rollback = $source -in @('pending','armed','checking','waiting','restoring','locked') -and $edge.Value -eq 'restoring'
        $result = $source -eq 'restoring' -and $edge.Value -in @('restored','locked')
        Assert-Design ($forward -or $cancel -or $rollback -or $result) "Unsafe transition from $source via $($edge.Name)"
    }
}
'PASS Ordered mutation path and no shortcuts'
foreach ($source in @('pending','armed','checking','waiting','restoring','locked')) {
    Assert-Design ($graph.$source.boot -eq 'restoring') "Unsafe boot from $source"
    if ($source -in @('armed','checking','waiting')) {
        Assert-Design ($graph.$source.timeout -eq 'restoring') "Unsafe timeout from $source"
    }
}
Assert-Design ($graph.restoring.failure -eq 'locked' -and $graph.locked.retry -eq 'restoring' -and $graph.restoring.verifyBaseline -eq 'restored') 'Recovery failure must lock further writes'
'PASS Boot, timeout and recovery failure paths'
$html = Get-Content -Raw -Encoding UTF8 "$root\docs\screens.html"
$screens = @('home','attacks','ports','protection','server','backups','alerts','settings','setup','detail','review')
foreach ($id in $screens) {
    Assert-Design (($html -split ('<section id="' + $id + '"')).Count -eq 2) "Missing or repeated screen $id"
    Assert-Design ($html.Contains('href="#' + $id + '"')) "Missing link to $id"
}
foreach ($part in ($html -split 'href="' | Select-Object -Skip 1)) {
    $link = ($part -split '"')[0]
    Assert-Design ($link.StartsWith('#') -and $link.Substring(1) -cin $screens) "Invalid destination $link"
}
Assert-Design ($html -notmatch '(?i)<script|<button|<form|https?://') 'Keep walkthrough offline and non-operational'
'PASS 11 screen destinations and offline navigation markup'
$plan = Get-Content -Raw -Encoding UTF8 "$root\docs\verification.md"
$threats = Get-Content -Raw -Encoding UTF8 "$root\docs\threat-model.md"
foreach ($number in 1..9) {
    Assert-Design (($plan -split "\| A$number \|").Count -eq 2) "Missing or duplicate acceptance case A$number"
}
foreach ($number in 1..10) {
    Assert-Design (($threats -split "\| T$number ").Count -eq 2) "Missing or duplicate threat T$number"
}
'PASS Nine acceptance cases and ten threat entries registered'
foreach ($folder in @($root,"$root\docs")) {
    foreach ($file in Get-ChildItem -Path $folder -Filter '*.md') {
        $body = Get-Content -Raw -Encoding UTF8 $file.FullName
        foreach ($fragment in ($body -split '\]\(' | Select-Object -Skip 1)) {
            $destination = ($fragment -split '\)')[0]
            if ($destination.StartsWith('#')) {
                $expected = $destination.Substring(1)
                $headings = foreach ($line in ($body -split "\r?\n")) {
                    if ($line -match '^#+ (.+)$') {
                        ($Matches[1].ToLowerInvariant() -replace '[^a-z0-9 -]', '') -replace ' ', '-'
                    }
                }
                Assert-Design ($headings -ccontains $expected) "Missing heading $destination in $file"
            } elseif (!$destination.StartsWith('https://')) {
                Assert-Design (Test-Path -LiteralPath "$folder\$destination" -PathType Leaf) "Missing file $destination"
            }
        }
    }
}
'PASS Local Markdown link targets'
