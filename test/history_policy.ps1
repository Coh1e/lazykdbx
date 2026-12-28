$ErrorActionPreference='Stop'
$exe=Join-Path $PSScriptRoot ../build/cli/lazykdbx.exe
$work=New-Item -ItemType Directory "$PSScriptRoot/../build/history-$([guid]::NewGuid().ToString('N'))"
$fixture=Join-Path $PSScriptRoot history_fixture.ps1
powershell.exe -NoProfile -File $fixture -Directory $work.FullName
if($LASTEXITCODE){throw 'KeePass baseline'}
foreach($mode in 'items','size','enabled','bounded','exact','below'){
    $row='fixture' | & $exe list "$work/$mode.kdbx"
    if($LASTEXITCODE -or $row -notmatch '^([0-9a-f]{32})\t'){throw 'Missing entry'}
    $id=$Matches[1]
    'fixture','new' | & $exe edit "$work/$mode.kdbx" $id Password "$work/$mode-edited.kdbx"
    if($LASTEXITCODE){throw "edit $mode"}
    if($mode -eq 'bounded'){
        $values=1..3 | ForEach-Object {'fixture' | & $exe get "$work/$mode-edited.kdbx" $id Password $_}
        if(($values -join ',') -ne '2024-a,2021-c,old'){throw "Order after edit $values"}
        $restored="$work/bounded-restored.kdbx"
        'fixture' | & $exe restore "$work/$mode-edited.kdbx" $id 2 $restored
        if($LASTEXITCODE){throw 'Bounded restore'}
        $current='fixture' | & $exe get $restored $id Password
        $remaining=1..3 | ForEach-Object {'fixture' | & $exe get $restored $id Password $_}
        $count=@('fixture' | & $exe history $restored $id).Count
        if($current -cne '2021-c' -or $count -ne 3 -or ($remaining -join ',') -cne '2024-a,old,new'){
            throw 'Restored version must become current before eviction'
        }
        'PASS bounded restore'
    }
    'fixture','after' | & $exe rename "$work/$mode-edited.kdbx" $id "$work/$mode-renamed.kdbx"
    if($LASTEXITCODE){throw "rename $mode"}
    $versions=@('fixture' | & $exe history "$work/$mode-renamed.kdbx" $id)
    $expected=@{items=0;size=0;enabled=3;bounded=3;exact=2;below=1}
    if($LASTEXITCODE -or $versions.Count -ne $expected[$mode]){throw "Stored history $mode $($versions.Count)"}
}
powershell.exe -NoProfile -File $fixture -Directory $work.FullName -Verify
if($LASTEXITCODE){throw 'KeePass verification'}
if(Test-Path "$PSScriptRoot/../build/web/core.mjs"){
    node "$PSScriptRoot/history_policy.mjs" $work.FullName
    if($LASTEXITCODE){throw 'WASM history verification'}
    foreach($mode in 'items','size','enabled','bounded','exact','below'){
        $file="$work/$mode-wasm.kdbx"
        $row='fixture' | & $exe list $file
        if($LASTEXITCODE -or $row -notmatch '^([0-9a-f]{32})\t'){throw 'Missing WASM entry'}
        $id=$Matches[1]
        $value='fixture' | & $exe get $file $id Password
        if($LASTEXITCODE -or $value -cne 'wasm-edit'){throw 'WASM field'}
        $versions=@('fixture' | & $exe history $file $id)
        $expected=@{items=0;size=0;enabled=4;bounded=3;exact=2;below=2}
        if($LASTEXITCODE -or $versions.Count -ne $expected[$mode]){throw "WASM history $mode"}
        "PASS Windows readback $mode"
    }
} else {Write-Warning 'WASM not built, skipping WASM roundtrip'}
