param([switch]$External)
$ErrorActionPreference='Stop'
$exe=Join-Path $PSScriptRoot ../build/cli/lazykdbx.exe
$crash=Join-Path $PSScriptRoot ../build/cli/store_crash.exe
cmake --build "$PSScriptRoot/../build/cli" --target lazykdbx store_crash
if ($LASTEXITCODE) {throw 'store build failed'}
$source=Get-ChildItem "$PSScriptRoot/../build" -Directory | Where-Object {
    $_.Name -match '^[0-9a-f]{32}$' -and (Test-Path "$_/result.kdbx") -and (Test-Path "$_/middle.kdbx")
} | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (!$source) {throw 'Run test/edit.ps1 first'}
$work=New-Item -ItemType Directory "$PSScriptRoot/../build/$([guid]::NewGuid().ToString('N'))"
$xc=Join-Path $PSScriptRoot ../build/tools/KeePassXC-2.8.0-x64/keepassxc-cli.exe
$environment=@{}
Push-Location $work
try {
    Copy-Item "$source/result.kdbx" original.kdbx
    $hash=(Get-FileHash original.kdbx).Hash
    $head='synthetic-only'| & $exe split original.kdbx vault
    if ($LASTEXITCODE -or $head -cnotmatch '^[0-9a-f]{64}$') {throw 'split'}
    $original=Join-Path $work original.kdbx
    $moved=Join-Path $work removed-from-use.kdbx
    if ([IO.Path]::GetDirectoryName($original) -ne $work.FullName -or
        [IO.Path]::GetDirectoryName($moved) -ne $work.FullName) {throw 'unexpected fixture path'}
    Move-Item -LiteralPath $original -Destination $moved
    if ((Test-Path original.kdbx) -or (Get-ChildItem vault -Filter *.kdbx -Recurse)) {throw 'source present'}
    $ref=Get-ChildItem vault -Filter 'T*lkref' -Recurse |Select-Object -First 1
    $v='synthetic-only'| & $exe open vault $ref.FullName Custom
    if ($LASTEXITCODE -or $v -cne 'field after edit') {throw 'direct read'}
    'synthetic-only'| & $exe join vault restored.kdbx
    if ($LASTEXITCODE -or (Get-FileHash restored.kdbx).Hash -ne $hash) {throw 'roundtrip'}
    'PASS split, original moved, reference opened, rebuilt file byte-identical'
    if ($External) {
        foreach ($key in 'XDG_CONFIG_HOME','XDG_CACHE_HOME','HOME','USERPROFILE','APPDATA','LOCALAPPDATA') {
            $environment[$key]=[Environment]::GetEnvironmentVariable($key,'Process')
            [Environment]::SetEnvironmentVariable($key,$work.FullName,'Process')
        }
        $value='synthetic-only'| & $xc show -q -s -a Custom restored.kdbx 'T<&>标题'
        if ($LASTEXITCODE -or $value -cne 'field after edit') {throw 'XC restoration'}
        'PASS KeePassXC independently opened restored library'
    }
    'synthetic-only'| & $crash snapshot "$source/middle.kdbx" vault
    if ($LASTEXITCODE -ne 86 -or @(Get-ChildItem vault/.lazykdbx/snapshots).Count -ne 1) {throw 'interruption'}
    'synthetic-only'| & $exe join vault after-crash.kdbx
    if ($LASTEXITCODE -or (Get-FileHash after-crash.kdbx).Hash -ne $hash) {throw 'lost last good version'}
    $id='synthetic-only'| & $exe snapshot "$source/middle.kdbx" vault
    if ($LASTEXITCODE -or $id -eq $head) {throw 'snapshot creation'}
    'synthetic-only'| & $exe join vault older.kdbx $id
    if ($LASTEXITCODE -or (Get-FileHash older.kdbx).Hash -ne (Get-FileHash "$source/middle.kdbx").Hash) {throw 'snapshot'}
    if ((Get-Content vault/.lazykdbx/HEAD) -ne $head) {throw 'snapshot unexpectedly changed HEAD'}
    'PASS simulated exit before manifest, retry, explicit version export and stable HEAD'
    'wrong' | & $exe join vault wrong.kdbx 2>$null
    if ($LASTEXITCODE -ne 3 -or (Test-Path wrong.kdbx)) {throw 'incorrect password'}
    'synthetic-only'| & $exe join vault older.kdbx 2>$null
    if ($LASTEXITCODE -ne 6 -or (Get-FileHash older.kdbx).Hash -ne (Get-FileHash "$source/middle.kdbx").Hash) {
        throw 'unexpected overwrite'
    }
    $rows=@(& $exe snapshots vault)
    if ($LASTEXITCODE -or $rows.Count -ne 2 -or $rows -cnotcontains "$head`tHEAD`thash-ok" -or
        $rows -cnotcontains "$id`tsnapshot`thash-ok") {throw 'snapshot list'}
    $restoredId='synthetic-only' | & $exe recover vault restored-tree
    if ($LASTEXITCODE -or $restoredId -cne $head) {throw 'restore HEAD'}
    'wrong' | & $exe recover vault unauthenticated $id 2>$null
    if ($LASTEXITCODE -ne 3 -or (Test-Path unauthenticated)) {throw 'recovered without authentication'}
    'synthetic-only' | & $exe recover vault restored-tree $id 2>$null
    if (!$LASTEXITCODE -or (Get-Content restored-tree/.lazykdbx/HEAD) -ne $head) {throw 'recovery overwrote existing vault'}
    $parts=Get-Content "vault/.lazykdbx/snapshots/$head"
    $part=Get-Item "vault/.lazykdbx/objects/$($parts[2])"
    $data=[IO.File]::ReadAllBytes($part.FullName)
    $data[-1]=$data[-1] -bxor 1
    [IO.File]::WriteAllBytes($part.FullName,$data)
    'synthetic-only'| & $exe join vault tampered.kdbx 2>$null
    if (!$LASTEXITCODE -or (Test-Path tampered.kdbx)) {throw 'tampered object'}
    'synthetic-only'| & $exe join vault independent.kdbx $id
    if ($LASTEXITCODE -or (Get-FileHash independent.kdbx).Hash -ne (Get-FileHash older.kdbx).Hash) {
        throw 'unaffected snapshot damaged'
    }
    'PASS tamper, wrong password and overwrite rejected; other snapshot still readable'
    $rows=@(& $exe snapshots vault 2>$null)
    if ($LASTEXITCODE -ne 1 -or $rows -cnotcontains "$head`tHEAD`tdamaged" -or
        $rows -cnotcontains "$id`tsnapshot`thash-ok") {throw 'damage report'}
    'synthetic-only'| & $exe join restored-tree rebuilt.kdbx
    if ($LASTEXITCODE -or (Get-FileHash rebuilt.kdbx).Hash -ne $hash) {throw 'recovered HEAD shares corrupt object'}
    Move-Item vault/.lazykdbx/HEAD lost-head
    $rows=@(& $exe snapshots vault 2>$null)
    if (!$LASTEXITCODE -or $rows -cnotcontains "$id`tsnapshot`thash-ok") {throw 'missing HEAD hides healthy version'}
    $restoredId='synthetic-only' | & $exe recover vault previous $id
    if ($LASTEXITCODE -or $restoredId -cne $id -or (Get-ChildItem previous -Recurse -Force -Filter '*.kdbx')) {
        throw 'restore without HEAD'
    }
    Move-Item vault source-offline
    $recovered=Get-ChildItem previous -Filter '*.lkref' -Recurse |Where-Object Name -Match ([regex]::Escape($ref.Name.Substring($ref.Name.Length-39,32)))
    if (!$recovered -or ('synthetic-only' | & $exe open previous $recovered.FullName Custom) -cne 'field after edit') {
        throw 'old tree not independently readable'
    }
    'synthetic-only'| & $exe join previous from-tree.kdbx
    if ($LASTEXITCODE -or (Get-FileHash from-tree.kdbx).Hash -ne (Get-FileHash older.kdbx).Hash) {throw 'old tree roundtrip'}
    'PASS snapshot listing, corrupt HEAD object, missing HEAD, independent directory recovery by ID and exact re-export'
} finally {
    foreach ($key in $environment.Keys) { [Environment]::SetEnvironmentVariable($key,$environment[$key],'Process') }
    Pop-Location
}
