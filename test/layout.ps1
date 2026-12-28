# Run edit.ps1 first.
param([switch]$External,[switch]$Console)
$ErrorActionPreference='Stop'
cmake --build "$PSScriptRoot/../build/cli" --target lazykdbx store_crash
if ($LASTEXITCODE) {throw 'layout build'}
$source=Get-ChildItem "$PSScriptRoot/../build" -Directory | Where-Object {
    $_.Name -match '^[0-9a-f]{32}$' -and (Test-Path "$_/result.kdbx") -and (Test-Path "$_/middle.kdbx")
} | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (!$source) { throw 'Missing edit fixture' }
$exe=Join-Path $PSScriptRoot ../build/cli/lazykdbx.exe
$xc=Join-Path $PSScriptRoot ../build/tools/KeePassXC-2.8.0-x64/keepassxc-cli.exe
$work=New-Item -ItemType Directory "$PSScriptRoot/../build/$([guid]::NewGuid().ToString('N'))"
Push-Location $work
$environment=@{}
. "$PSScriptRoot/source-pins.ps1"
function Invoke-LayoutChoice($tree,$output,$match,$count,$action='choose') {
    $info=[Diagnostics.ProcessStartInfo]::new($exe,"sync $tree $output --interactive")
    $info.WorkingDirectory=$work.FullName
    $info.UseShellExecute=$false
    $info.RedirectStandardInput=$info.RedirectStandardError=$info.RedirectStandardOutput=$true
    $info.StandardErrorEncoding=[Text.UTF8Encoding]::new($false)
    $app=[Diagnostics.Process]::Start($info)
    try {
        $app.StandardInput.WriteLine($pw)
        for ($i=0;$i -lt $count;$i++) {
            $lines=foreach ($j in 1..4) {
                $line=$app.StandardError.ReadLineAsync()
                if (!$line.Wait(5000) -or !$line.Result) {throw 'Missing interactive diagnostic'}
                $line.Result
            }
            if ($lines[0] -notmatch '^Duplicate (group|entry) [a-f0-9]{32}$' -or
                $lines[1] -notmatch '^1 ' -or $lines[2] -notmatch '^2 ' -or
                $lines[3] -notlike 'Keep path*' -or "$lines".Contains($work.FullName)) {throw 'Invalid choice prompt'}
            $pick=if ($lines[1] -match $match) {'1'} elseif ($lines[2] -match $match) {'2'} else {throw 'Path not offered'}
            Test-SourcePins $tree $true
            if ($action -eq 'change') {$null=New-Item -ItemType Directory "$tree/整理/late-change"}
            if ($action -eq 'invalid') {$pick='12'}
            if ($action -eq 'cancel') {$pick=''}
            $app.StandardInput.WriteLine($pick)
        }
        $app.StandardInput.Close()
        $expected=if ($action -eq 'choose') {0} else {8}
        if (!$app.WaitForExit(6000) -or $app.ExitCode -ne $expected -or $app.StandardOutput.ReadToEnd().Length -or
            (Test-Path $output) -ne ($expected -eq 0)) {throw "Interactive $action failed"}
        Test-SourcePins $tree $false
    } finally {
        if (!$app.HasExited) {$app.Kill()}
        $app.Dispose()
    }
}
try {
    $pw='synthetic-only'
    $pw | & $exe split "$source/result.kdbx" Vault
    if ($LASTEXITCODE) {throw 'split'}
    $snapshotId=[IO.File]::ReadAllText("$work/Vault/.lazykdbx/HEAD").Trim()
    $manifestFile="$work/Vault/.lazykdbx/snapshots/$snapshotId"
    $lastPart=[IO.File]::ReadAllLines($manifestFile)[-1]
    foreach ($busy in $manifestFile,"$work/Vault/.lazykdbx/objects/$lastPart") {
        $writer=[IO.File]::Open($busy,'Open','Write','ReadWrite')
        try {
            $pw | & $exe sync Vault busy.kdbx 2>$null
            if ($LASTEXITCODE -ne 6 -or (Test-Path busy.kdbx)) {throw 'Busy source accepted'}
        } finally {$writer.Dispose()}
        Test-SourcePins Vault $false
    }
    'PASS busy manifest and final ciphertext block refused, no export'
    $root=Get-ChildItem Vault -Directory | Where-Object Name -ne '.lazykdbx'
    $id=($pw | & $exe list Vault | Where-Object {$_ -match '标题'}).Substring(0,32)
    $item=Get-ChildItem Vault -File -Recurse | Where-Object Name -Match $id
    $demo=New-Item -ItemType Directory -Path (Join-Path $root.FullName 'Demo')
    Move-Item -LiteralPath $item.FullName -Destination (Join-Path $demo.FullName 'Renamed.lkref')
    Rename-Item -LiteralPath $root.FullName -NewName '整理'
    $draft='Vault/整理/Demo/新 & New.lkref'
    & $exe new $draft
    if ($LASTEXITCODE) {throw 'new'}
    $record=Get-Content -LiteralPath $draft -Raw
    if ($record -cnotmatch '^LK\+ ([0-9a-f]{32})\n$') {throw 'draft format'}
    $newId=$Matches[1]
    foreach ($scenario in 'interrupt','add') {
        $info=[Diagnostics.ProcessStartInfo]::new("$PSScriptRoot/../build/cli/store_crash.exe","sync Vault $scenario.kdbx")
        $info.WorkingDirectory=$work.FullName
        $info.UseShellExecute=$false
        $info.RedirectStandardInput=$info.RedirectStandardError=$true
        $app=[Diagnostics.Process]::Start($info)
        try {
            $app.StandardInput.WriteLine($pw)
            $ready=$app.StandardError.ReadLineAsync()
            if (!$ready.Wait(5000) -or $ready.Result -ne 'Candidate ready') {throw 'Candidate not staged'}
            Test-SourcePins Vault $true
            if (Test-Path Vault/整理/Demo/.lkgroup) {throw 'Premature group marker'}
            foreach ($pin in 'Vault/整理/.lkgroup','Vault/整理/Demo/Renamed.lkref',$draft) {
                try {
                    $stream=[IO.File]::Open((Join-Path $work.FullName $pin),'Open','Write','ReadWrite')
                    $stream.Dispose()
                    throw "Unpinned $pin"
                } catch [IO.IOException] {
                    if (($_.Exception.HResult -band 65535) -ne 32) {throw}
                }
            }
            if ($scenario -eq 'add') {
                & $exe new 'Vault/整理/late.lkref'
                if ($LASTEXITCODE) {throw 'Concurrent draft'}
                $app.StandardInput.WriteLine('Y')
                $expected=8
            } else {
                $app.StandardInput.Close()
                $expected=6
            }
            if (!$app.WaitForExit(5000) -or $app.ExitCode -ne $expected -or
                (Test-Path "$scenario.kdbx") -or (Test-Path Vault/整理/Demo/.lkgroup)) {
                throw "Unexpected publication after $scenario"
            }
        } finally {
            if (!$app.HasExited) {$app.Kill()}
            $app.Dispose()
        }
    }
    Move-Item -LiteralPath 'Vault/整理/late.lkref' -Destination .
    'PASS pinned HEAD, manifest, ciphertext, references and group marker, failed publication leaves no export'
    $rootMarker=(Get-FileHash -LiteralPath 'Vault/整理/.lkgroup').Hash
    $null=New-Item -ItemType Directory -Path 'Vault/整理/Demo/Nested'
    $blocked=Join-Path $work.FullName 'occupied.kdbx'
    [IO.File]::WriteAllText($blocked,'public sentinel')
    $pw | & $exe sync Vault $blocked 2>$null
    if ($LASTEXITCODE -ne 6 -or [IO.File]::ReadAllText($blocked) -cne 'public sentinel' -or
        (Test-Path Vault/整理/Demo/.lkgroup) -or (Test-Path Vault/整理/Demo/Nested/.lkgroup) -or
        (Get-FileHash -LiteralPath 'Vault/整理/.lkgroup').Hash -ne $rootMarker -or
        (Get-Content -LiteralPath $draft -Raw) -cne $record) {throw 'Marker rollback on occupied destination'}
    'PASS occupied destination preserves prior marker and draft, no new group markers'
    foreach ($race in 'kill','flushed','collision') {
        $info.Arguments='sync Vault race.kdbx'
        $app=[Diagnostics.Process]::Start($info)
        try {
            $app.StandardInput.WriteLine($pw)
            $ready=$app.StandardError.ReadLineAsync()
            if (!$ready.Wait(5000) -or $ready.Result -ne 'Candidate ready') {throw 'Missing race setup'}
            $app.StandardInput.WriteLine('Y')
            $next=$app.StandardError.ReadLineAsync()
            if (!$next.Wait(5000) -or $next.Result -notin 'Marker Demo','Marker Nested') {throw 'No second marker'}
            $paths=@("$work/Vault/整理/Demo/.lkgroup","$work/Vault/整理/Demo/Nested/.lkgroup")
            $index=[int]($next.Result -eq 'Marker Nested')
            $other=$paths[$index]
            $own=$paths[1-$index]
            if (!(Test-Path -LiteralPath $own)) {throw 'Missing first marker'}
            if ($race -eq 'flushed') {
                $app.StandardInput.WriteLine('Y')
                $flushed=$app.StandardError.ReadLineAsync()
                if (!$flushed.Wait(5000) -or $flushed.Result -ne 'Ciphertext flushed' -or
                    !(Test-Path -LiteralPath $other) -or
                    @(Get-ChildItem -Force -Filter 'race.kdbx*').Count -ne 1) {throw 'Missing staged files'}
            }
            if ($race -ne 'collision') {
                $app.Kill()
                if (!$app.WaitForExit(5000) -or (Test-Path -LiteralPath $own) -or
                    (Test-Path -LiteralPath $other) -or @(Get-ChildItem -Force -Filter 'race.kdbx*').Count -or
                    (Get-FileHash -LiteralPath 'Vault/整理/.lkgroup').Hash -ne $rootMarker -or
                    (Get-Content -LiteralPath $draft -Raw) -cne $record) {
                    throw "Staged files survived forced exit at $race"
                }
                "PASS forced exit at $race leaves no new markers or temporary output"
                continue
            }
            $bytes=[Text.Encoding]::ASCII.GetBytes('public competing marker')
            $file=[IO.File]::Open($other,'CreateNew','Write','None')
            try {$file.Write($bytes,0,$bytes.Length)} finally {$file.Dispose()}
            $app.StandardInput.WriteLine('Y')
            if (!$app.WaitForExit(5000) -or $app.ExitCode -ne 6 -or (Test-Path race.kdbx) -or
                (Test-Path -LiteralPath $own) -or [IO.File]::ReadAllText($other) -cne 'public competing marker') {
                throw 'Rollback removed another writer marker or kept our own'
            }
            Move-Item -LiteralPath $other -Destination competing-marker
            'PASS second marker collision preserves competing file and removes only the first new marker'
        } finally {
            if (!$app.HasExited) {$app.Kill()}
            $app.Dispose()
        }
    }
    & $exe new $draft 2>$null
    if (!$LASTEXITCODE -or (Get-Content -LiteralPath $draft -Raw) -cne $record) {throw 'draft overwrite'}
    $pw | & $exe sync Vault arranged.kdbx
    if ($LASTEXITCODE) {throw "sync $LASTEXITCODE"}
    if (($pw | & $exe get arranged.kdbx $id Custom) -cne 'field after edit') {throw 'custom'}
    if (@($pw | & $exe history arranged.kdbx $id).Count -ne 4) {throw 'history'}
    if (!(Test-Path Vault/整理/Demo/.lkgroup) -or !(Test-Path Vault/整理/Demo/Nested/.lkgroup)) {throw 'group identity'}
    if (($pw | & $exe open arranged.kdbx $draft Title) -cne '新 & New') {throw 'new title'}
    foreach ($field in 'UserName','Password','URL','Notes') {
        $empty=$pw | & $exe get arranged.kdbx $newId $field
        if ($LASTEXITCODE -or $empty) {throw "empty $field"}
    }
    $pw,'synthetic-new-value' | & $exe edit arranged.kdbx $newId Password populated.kdbx
    if ($LASTEXITCODE -or ($pw | & $exe open populated.kdbx $draft Password) -cne 'synthetic-new-value') {throw 'populate'}
    if ((Get-Content -LiteralPath $draft -Raw) -cne $record) {throw 'draft changed'}
    'PASS draft UUID, title, empty standard fields, protected field edit, no overwrite'
    $result=$pw | & $exe generate populated.kdbx $newId generated.kdbx
    if ($LASTEXITCODE -or $result) {throw 'generated password stdout'}
    $generated=$pw | & $exe get generated.kdbx $newId Password
    if ($LASTEXITCODE -or $generated -cnotmatch '^[a-zA-Z0-9_-]{24}$') {throw 'generated format'}
    if (@($pw | & $exe history generated.kdbx $newId).Count -ne 2) {throw 'generated history'}
    foreach ($n in 15,16,256,257) {
        $result=$pw | & $exe generate populated.kdbx $newId "generated-$n.kdbx" $n 2>$null
        if ($result) {throw 'generation stdout'}
        if ($n -in 15,257) {
            if ($LASTEXITCODE -ne 64 -or (Test-Path "generated-$n.kdbx")) {throw 'invalid length'}
        } else {
            if ($LASTEXITCODE -or ($pw | & $exe get "generated-$n.kdbx" $newId Password).Length -ne $n) {throw 'boundary'}
        }
    }
    'PASS generated password, bounds, native history and silent stdout'
    if ($External) {
        foreach ($key in 'XDG_CONFIG_HOME','XDG_CACHE_HOME','HOME','USERPROFILE','APPDATA','LOCALAPPDATA') {
            $environment[$key]=[Environment]::GetEnvironmentVariable($key,'Process')
            [Environment]::SetEnvironmentVariable($key,$work.FullName,'Process')
        }
        $value=$pw | & $xc show -q -s -a Custom arranged.kdbx Demo/Renamed
        if ($LASTEXITCODE -or $value -cne 'field after edit') {throw 'XC'}
        $value=$pw | & $xc show -q -s -a Password populated.kdbx 'Demo/新 & New'
        if ($LASTEXITCODE -or $value -cne 'synthetic-new-value') {throw 'XC new password'}
        'PASS KeePassXC read new password'
        $value=$pw | & $xc show -q -s -a Password generated.kdbx 'Demo/新 & New'
        if ($LASTEXITCODE -or $value -cne $generated) {throw 'XC generated password'}
        'PASS KeePassXC independently read generated password'
    }
    Copy-Item Vault/整理/Demo/Renamed.lkref Vault/整理/copy.lkref
    foreach ($action in 'cancel','invalid','change','choose') {
        Invoke-LayoutChoice Vault "prompt-$action.kdbx" 'copy\.lkref$' 1 $action
        if ($action -eq 'change') {
            if (Test-Path Vault/整理/late-change/.lkgroup) {throw 'Unexpected interactive marker'}
            Move-Item Vault/整理/late-change .
        }
    }
    if (($pw | & $exe get prompt-choose.kdbx $id Title) -cne 'copy') {throw 'Wrong interactive title'}
    'PASS interactive choice, cancel, malformed input and concurrent folder change'
    foreach ($title in 'Renamed','copy') {
        $preferred=if ($title -eq 'Renamed') {'整理\Demo\Renamed.lkref'} else {'整理/copy.lkref'}
        $out="prefer-$title.kdbx"
        $pw | & $exe sync Vault $out --prefer-entry $id $preferred
        if ($LASTEXITCODE -or ($pw | & $exe get $out $id Title) -cne $title -or
            @($pw | & $exe history $out $id).Count -ne 4) {throw "preferred entry $title"}
        if ($External) {
            $lookup=if ($title -eq 'Renamed') {'Demo/Renamed'} else {'copy'}
            $value=$pw | & $xc show -q -s -a Custom $out $lookup
            if ($LASTEXITCODE -or $value -cne 'field after edit') {throw "XC preferred entry $title"}
        }
    }
    if (!(Test-Path Vault/整理/Demo/Renamed.lkref) -or !(Test-Path Vault/整理/copy.lkref)) {throw 'Reference removed'}
    foreach ($bad in @(@($newId,'整理/copy.lkref'),@($id,'整理/unknown.lkref'),@($id,'../整理/copy.lkref'))) {
        $pw | & $exe sync Vault wrong.kdbx --prefer-entry $bad[0] $bad[1] 2>$null
        if ($LASTEXITCODE -ne 8 -or (Test-Path wrong.kdbx)) {throw 'Wrong preference accepted'}
    }
    Copy-Item Vault/整理/copy.lkref Vault/整理/third.lkref
    $pw | & $exe sync Vault third.kdbx --prefer-entry $id '整理/copy.lkref' 2>$null
    if ($LASTEXITCODE -ne 8 -or (Test-Path third.kdbx)) {throw 'Third copy accepted'}
    Move-Item Vault/整理/third.lkref .
    'PASS explicit choice of either duplicate, wrong ID/path and third copy refused'
    New-Item -ItemType Directory Vault/整理/Pending | Out-Null
    $pw | & $exe sync Vault dup.kdbx 2>$null
    if ($LASTEXITCODE -ne 8 -or (Test-Path dup.kdbx)) {throw "duplicate $LASTEXITCODE"}
    $msg=$pw | & $exe sync Vault conflict.kdbx --restore-missing 2>&1
    if ($LASTEXITCODE -ne 8 -or "$msg" -notmatch "Duplicate entry $id" -or (Test-Path conflict.kdbx)) {throw 'ambiguous recovery'}
    if (!"$msg".Contains('整理\Demo\Renamed.lkref') -or !"$msg".Contains('整理\copy.lkref') -or
        "$msg".Contains($work.FullName) -or "$msg".Contains('T<&>标题')) {throw 'duplicate path diagnostics'}
    if (Test-Path Vault/整理/Pending/.lkgroup) {throw 'identity created on conflict'}
    Move-Item Vault/整理/copy.lkref .
    $pw | & $exe sync Vault stale.kdbx --prefer-entry $id '整理/Demo/Renamed.lkref' 2>$null
    if ($LASTEXITCODE -ne 8 -or (Test-Path stale.kdbx)) {throw 'Stale preference accepted'}
    $duplicate=New-Item -ItemType Directory -Path 'Vault/整理/分组副本'
    Copy-Item -LiteralPath 'Vault/整理/Demo/.lkgroup' -Destination $duplicate -Force
    $msg=$pw | & $exe sync Vault group-duplicate.kdbx --restore-missing 2>&1
    if ($LASTEXITCODE -ne 8 -or (Test-Path group-duplicate.kdbx) -or
        !"$msg".Contains('Duplicate group') -or !"$msg".Contains('整理\Demo') -or
        !"$msg".Contains('整理\分组副本') -or (Test-Path Vault/整理/Pending/.lkgroup)) {
        throw 'duplicate group paths or premature marker'
    }
    Move-Item -LiteralPath $duplicate.FullName -Destination duplicate-outside
    'PASS duplicate entry and group report both relative paths without source titles or writes'
    Move-Item Vault/整理/Demo/Renamed.lkref .
    $pw | & $exe sync Vault missing.kdbx 2>$null
    if ($LASTEXITCODE -ne 8 -or (Test-Path missing.kdbx)) {throw 'missing'}
    $msg=$pw | & $exe sync Vault recovered.kdbx --restore-missing 2>&1
    if ($LASTEXITCODE -or "$msg" -notmatch "Missing entry $id") {throw "missing diagnostic $msg"}
    if (($pw | & $exe get recovered.kdbx $id Title) -cne 'T<&>标题') {throw 'original title'}
    if (Test-Path Vault/整理/Demo/Renamed.lkref) {throw 'recovery wrote to source'}
    $pw | & $exe split arranged.kdbx Second
    if ($LASTEXITCODE) {throw 'split arranged'}
    $sub=Get-ChildItem Second -Recurse -Directory | Where-Object Name -Like 'Demo *'
    $groupId=[IO.File]::ReadAllText((Join-Path $sub.FullName '.lkgroup')).Substring(4,32)
    $otherGroup=Join-Path $sub.Parent.FullName '另一份'
    Copy-Item -LiteralPath $sub.FullName -Destination $otherGroup -Recurse -Force
    Invoke-LayoutChoice Second prompt-group.kdbx '另一份$' 1
    if ($External) {
        $value=$pw | & $xc show -q -s -a Custom prompt-group.kdbx '另一份/Renamed'
        if ($LASTEXITCODE -or $value -cne 'field after edit') {throw 'XC interactive group'}
    }
    $originalPath=Join-Path $sub.Parent.Name $sub.Name
    $otherPath=Join-Path $sub.Parent.Name '另一份'
    foreach ($selection in $originalPath,$otherPath) {
        $label=if ($selection -eq $originalPath) {'Demo'} else {'另一份'}
        $out="group-$label.kdbx"
        $pw | & $exe sync Second $out --prefer-group $groupId $selection
        if ($LASTEXITCODE -or ($pw | & $exe get $out $id Custom) -cne 'field after edit' -or
            ($pw | & $exe get $out $newId Title) -cne '新 & New') {throw "Selected group $label"}
        if ($External) {
            $value=$pw | & $xc show -q -s -a Custom $out "$label/Renamed"
            if ($LASTEXITCODE -or $value -cne 'field after edit') {throw 'XC selected group'}
        }
    }
    $originalLeaf=Get-ChildItem -LiteralPath $sub.FullName -File | Where-Object Name -Match $id
    $outside=Join-Path $sub.Parent.FullName '额外副本.lkref'
    Copy-Item -LiteralPath $originalLeaf.FullName -Destination $outside
    $selectedLeaf=Join-Path $otherPath $originalLeaf.Name
    $pw | & $exe sync Second mixed.kdbx --prefer-group $groupId $otherPath --prefer-entry $id $selectedLeaf
    if ($LASTEXITCODE -or ($pw | & $exe get mixed.kdbx $id Title) -cne 'Renamed') {throw 'Mixed choices'}
    Move-Item -LiteralPath $outside -Destination extra.lkref
    $peerLeaf=Join-Path $otherGroup $originalLeaf.Name
    Rename-Item -LiteralPath $peerLeaf -NewName '改过名称.lkref'
    $pw | & $exe sync Second renamed-copy.kdbx --prefer-group $groupId $originalPath 2>$null
    if ($LASTEXITCODE -ne 8 -or (Test-Path renamed-copy.kdbx)) {throw 'Rename lost'}
    Rename-Item -LiteralPath (Join-Path $otherGroup '改过名称.lkref') -NewName $originalLeaf.Name
    $unique=Join-Path $otherGroup '独有草稿.lkref'
    & $exe new $unique
    if ($LASTEXITCODE) {throw 'Group draft'}
    $msg=$pw | & $exe sync Second lost.kdbx --prefer-group $groupId $originalPath 2>&1
    if ($LASTEXITCODE -ne 8 -or "$msg" -notmatch 'Unmatched contents' -or (Test-Path lost.kdbx)) {
        throw 'Unique group draft silently discarded'
    }
    $pw | & $exe sync Second kept.kdbx --prefer-group $groupId $otherPath
    if ($LASTEXITCODE -or ($pw | & $exe open kept.kdbx $unique Title) -cne '独有草稿') {throw 'Draft not retained'}
    $newFolder=New-Item -ItemType Directory -Path (Join-Path $sub.FullName '尚未同步')
    $pw | & $exe sync Second unsafe.kdbx --prefer-group $groupId $otherPath 2>$null
    if ($LASTEXITCODE -ne 8 -or (Test-Path unsafe.kdbx) -or
        [IO.File]::Exists((Join-Path $newFolder.FullName '.lkgroup'))) {throw 'Unmarked group lost'}
    Move-Item -LiteralPath $newFolder.FullName -Destination outside
    Move-Item -LiteralPath $otherGroup -Destination outside-copy
    $pw | & $exe sync Second stale-group.kdbx --prefer-group $groupId $originalPath 2>$null
    if ($LASTEXITCODE -ne 8 -or (Test-Path stale-group.kdbx)) {throw 'Stale group preference'}
    'PASS group choice, nested copy, unique draft retained or refused, unmarked folder and stale choice refused'
    Move-Item -LiteralPath $sub.FullName -Destination removed
    $msg=$pw | & $exe sync Second recovered-group.kdbx --restore-missing 2>&1
    if ($LASTEXITCODE -or "$msg" -notmatch 'Missing group' -or "$msg" -notmatch "Missing entry $id") {throw "group $msg"}
    if ($External) {
        $value=$pw | & $xc show -q -s -a Custom recovered-group.kdbx Demo/Renamed
        if ($LASTEXITCODE -or $value -cne 'field after edit') {throw 'XC group recovery'}
    }
    'PASS explicit recovery of missing entry and subtree, duplicate UUID remains ambiguous'
    $pw | & $exe join Vault original.kdbx
    if ($LASTEXITCODE -or (Get-FileHash original.kdbx).Hash -ne (Get-FileHash "$source/result.kdbx").Hash) {throw 'snapshot'}
    'PASS offline rename, move, new group, native history, conflict rejection and intact snapshot'
    $null=$pw | & $exe split "$source/result.kdbx" TwinTree
    if ($LASTEXITCODE) {throw 'split twins'}
    $root=Get-ChildItem TwinTree -Directory | Where-Object Name -ne '.lazykdbx'
    $twin=New-Item -ItemType Directory -Path (Join-Path $root.FullName '同名组')
    $pair=@(Get-ChildItem -LiteralPath $root.FullName -File -Filter '*.lkref')
    if ($pair.Count -ne 2) {throw 'missing pair'}
    $ids=@()
    foreach ($item in $pair) {
        $identity=[IO.File]::ReadAllText($item.FullName).Substring(4,32)
        $ids+=$identity
        Move-Item -LiteralPath $item.FullName -Destination (Join-Path $twin.FullName "相同标题 [$identity].lkref")
    }
    $literal='普通名称 ['+('z'*32)+']'
    $named=Join-Path $twin.FullName "$literal.lkref"
    & $exe new $named
    if ($LASTEXITCODE) {throw 'draft with literal brackets'}
    $pw | & $exe sync TwinTree twins.kdbx
    if ($LASTEXITCODE) {throw 'distinct UUIDs or bracketed literal rejected'}
    foreach ($identity in $ids) {
        if (($pw | & $exe get twins.kdbx $identity Title) -cne '相同标题') {throw 'twin title'}
        $before=$pw | & $exe get TwinTree $identity Custom
        if ($LASTEXITCODE -or !$before -or ($pw | & $exe get twins.kdbx $identity Custom) -cne $before -or
            $LASTEXITCODE) {throw 'twin content mismatch'}
    }
    if (($pw | & $exe open twins.kdbx $named Title) -cne $literal) {throw 'literal suffix lost'}
    'PASS same title and parent with distinct UUIDs, non-hex bracket suffix preserved'
    $choiceDir=New-Item -ItemType Directory -Path (Join-Path $root.FullName '批量选择')
    $choices=@()
    foreach ($i in 0,1) {
        $leaf="选中 $i.lkref"
        $relative=Join-Path $root.Name "批量选择/$leaf"
        Copy-Item -LiteralPath (Join-Path $twin.FullName "相同标题 [$($ids[$i])].lkref") -Destination (Join-Path $choiceDir.FullName $leaf)
        $choices+=,@('--prefer-entry',$ids[$i],$relative)
    }
    $one=$choices[0]
    $msg=$pw | & $exe sync TwinTree incomplete.kdbx 2>&1
    if ($LASTEXITCODE -ne 8 -or (Test-Path incomplete.kdbx)) {throw 'Missing multiple conflicts'}
    foreach ($i in 0,1) {
        if (!"$msg".Contains("Duplicate entry $($ids[$i])") -or
            !"$msg".Contains("批量选择\选中 $i.lkref") -or
            !"$msg".Contains("同名组\相同标题 [$($ids[$i])].lkref")) {throw 'Incomplete conflict diagnostics'}
    }
    $repeat=$one+$one
    $badPath=$one+@('--prefer-entry',$ids[1],$one[2])
    foreach ($bad in @($one,$repeat,$badPath)) {
        $pw | & $exe sync TwinTree incomplete.kdbx @bad 2>$null
        if ($LASTEXITCODE -ne $(if ($bad[4] -eq $ids[0]) {64} else {8}) -or
            (Test-Path incomplete.kdbx) -or [IO.File]::Exists((Join-Path $choiceDir.FullName '.lkgroup'))) {
            throw 'Partial or repeated resolution published a result'
        }
    }
    if ($Console) {
        Copy-Item -LiteralPath $exe -Destination ./lazykdbx.exe
        gcc -std=c11 -O2 -Wall -Wextra -Werror -static "$PSScriptRoot/windows_console.c" -o windows_console.exe
        if ($LASTEXITCODE) {throw 'ConPTY build'}
        ./windows_console.exe --layout
        if ($LASTEXITCODE -or (Test-Path console-cancel.kdbx)) {throw 'ConPTY layout'}
        foreach ($j in 0,1) {
            if (($pw | & $exe get console-save.kdbx $ids[$j] Title) -cne "选中 $j") {throw 'Console selected wrong title'}
            if ($External) {
                $value=$pw | & $xc show -q -a Title console-save.kdbx "批量选择/选中 $j"
                if ($LASTEXITCODE -or $value -cne "选中 $j") {throw 'XC console path mismatch'}
            }
        }
    }
    Invoke-LayoutChoice TwinTree prompt-pair.kdbx '批量选择' 2
    foreach ($j in 0,1) {
        if (($pw | & $exe get prompt-pair.kdbx $ids[$j] Title) -cne "选中 $j") {throw 'Interactive pair'}
    }
    'PASS interactive nested group and two independent entries'
    foreach ($i in 0,1) {
        $order=$choices[$i]+$choices[1-$i]
        $out="chosen-pair-$i.kdbx"
        $pw | & $exe sync TwinTree $out @order
        if ($LASTEXITCODE) {throw 'Multiple entry choices failed'}
        foreach ($j in 0,1) {
            if (($pw | & $exe get $out $ids[$j] Title) -cne "选中 $j") {throw 'UUID mismatch'}
            if ($External) {
                $value=$pw | & $xc show -q -a Title $out "批量选择/选中 $j"
                if ($LASTEXITCODE -or $value -cne "选中 $j") {throw 'XC selected path mismatch'}
            }
        }
    }
    'PASS two independent choices in either order, incomplete or repeated choices publish nothing'
} finally {
    foreach ($key in $environment.Keys) {[Environment]::SetEnvironmentVariable($key,$environment[$key],'Process')}
    Pop-Location
}
