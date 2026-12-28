# Run test/reader.ps1 and test/roundtrip.ps1 first.
param([switch]$External)
$ErrorActionPreference='Stop'
$dirs=Get-ChildItem "$PSScriptRoot/../build" -Directory | Where-Object Name -Match '^[0-9a-f]{32}$' |
    Sort-Object LastWriteTime -Descending
$formats=$dirs|Where-Object {Test-Path "$_/bad.kdbx"}|Select-Object -First 1
$versions=$dirs|Where-Object {Test-Path "$_/output.kdbx"}|Select-Object -First 1
if (!$formats -or !$versions) {throw 'Missing synthetic fixtures'}
$exe=Join-Path $PSScriptRoot ../build/cli/lazykdbx.exe
$xc=Join-Path $PSScriptRoot ../build/tools/KeePassXC-2.8.0-x64/keepassxc-cli.exe
$work=New-Item -ItemType Directory "$PSScriptRoot/../build/$([guid]::NewGuid().ToString('N'))"
Push-Location $work
$environment=@{}
try {
    foreach ($mode in 'AES','D','ID') {
        Copy-Item "$formats/$mode.kdbx" .
        $id=('synthetic-密' | & $exe list "$mode.kdbx")[0].Substring(0,32)
        $hash=(Get-FileHash "$mode.kdbx").Hash
        'synthetic-密','changed-密-0123456789'| & $exe edit "$mode.kdbx" $id Password "$mode-edited.kdbx"
        if ($LASTEXITCODE -or (Get-FileHash "$mode.kdbx").Hash -ne $hash) {throw "edit failed for $mode"}
        $rootId=('synthetic-密' | & $exe tree "$mode.kdbx")[0].Substring(1,32)
        'synthetic-密','Destination' | & $exe add-group "$mode.kdbx" $rootId "$mode-group.kdbx"
        if ($LASTEXITCODE) {throw "group $mode"}
        $dest=('synthetic-密' | & $exe tree "$mode-group.kdbx" | Where-Object {$_ -match 'Destination$'}).Substring(1,32)
        'synthetic-密' | & $exe move "$mode-group.kdbx" $id $dest "$mode-move.kdbx"
        if ($LASTEXITCODE) {throw "move $mode"}
        $v=[BitConverter]::ToUInt32([IO.File]::ReadAllBytes("$PWD/$mode.kdbx"),8)
        if ([BitConverter]::ToUInt32([IO.File]::ReadAllBytes("$PWD/$mode-move.kdbx"),8) -ne $v) {throw 'format version changed'}
        $next='new-密-test'
        'synthetic-密',$next,$next | & $exe rekey "$mode.kdbx" "$mode-rekey.kdbx"
        if ($LASTEXITCODE -or (Get-FileHash "$mode.kdbx").Hash -ne $hash) {throw "rekey $mode"}
        $old='synthetic-密' | & $exe list "$mode-rekey.kdbx" 2>$null
        if ($LASTEXITCODE -ne 3 -or $old) {throw 'old password accepted'}
    }
    foreach ($bad in 'empty','mismatch','unchanged','wrong') {
        $old=if ($bad -eq 'wrong') {'wrong'} else {'synthetic-密'}
        $change=switch ($bad) {'empty' {''} 'unchanged' {$old} default {$next}}
        $confirm=if ($bad -eq 'mismatch') {'different'} else {$change}
        $old,$change,$confirm | & $exe rekey AES.kdbx invalid.kdbx 2>$null
        if (!$LASTEXITCODE -or (Test-Path invalid.kdbx)) {throw "invalid rekey accepted $bad"}
    }
    Copy-Item "$versions/output.kdbx" base.kdbx
    $hash=(Get-FileHash base.kdbx).Hash
    $id=('synthetic-only' | & $exe list base.kdbx | Where-Object {$_ -match 'same'})[0].Substring(0,32)
    'synthetic-only','field after edit'| & $exe edit base.kdbx $id Custom middle.kdbx
    if ($LASTEXITCODE) {throw 'custom edit failed'}
    'synthetic-only','T<&>标题'| & $exe edit middle.kdbx $id Title result.kdbx
    if ($LASTEXITCODE) {throw 'title edit failed'}
    $history='synthetic-only'| & $exe history result.kdbx $id
    if ($LASTEXITCODE -or $history.Count -ne 3) {throw 'history list'}
    'synthetic-only'| & $exe restore result.kdbx $id 1 restored-entry.kdbx
    if ($LASTEXITCODE) {throw 'entry restore failed'}
    'synthetic-only'| & $exe restore result.kdbx $id 4 missing.kdbx 2>$null
    if ($LASTEXITCODE -ne 5 -or (Test-Path missing.kdbx)) {throw 'absent version accepted'}
    powershell.exe -NoProfile -File "$PSScriptRoot/verify-edit.ps1" -Directory $work.FullName
    if ($LASTEXITCODE) {throw 'KeePass verification failed'}
    if ($External) {
        foreach ($key in 'XDG_CONFIG_HOME','XDG_CACHE_HOME','HOME','USERPROFILE','APPDATA','LOCALAPPDATA') {
            $environment[$key]=[Environment]::GetEnvironmentVariable($key,'Process')
            [Environment]::SetEnvironmentVariable($key,$work.FullName,'Process')
        }
        $value='synthetic-only'| & $xc show -q -s -a Custom result.kdbx 'T<&>标题'
        if ($LASTEXITCODE -or $value -cne 'field after edit') {throw 'KeePassXC verification failed'}
        'PASS KeePassXC read the new UTF-8 title and protected custom field'
    }
    $saved=(Get-FileHash result.kdbx).Hash
    'synthetic-only','no'| & $exe edit base.kdbx $id Custom result.kdbx 2>$null
    if ($LASTEXITCODE -ne 6 -or (Get-FileHash result.kdbx).Hash -ne $saved) {throw 'overwrote destination'}
    'wrong','no'| & $exe edit base.kdbx $id Custom refused.kdbx 2>$null
    if ($LASTEXITCODE -ne 3 -or (Test-Path refused.kdbx)) {throw 'wrong password'}
    'synthetic-only','no'| & $exe edit base.kdbx $id Missing refused.kdbx 2>$null
    if ($LASTEXITCODE -ne 5 -or (Test-Path refused.kdbx)) {throw 'missing field'}
    if ((Get-FileHash base.kdbx).Hash -ne $hash) {throw 'source changed'}
    'PASS errors do not replace destination, modify source or publish invalid files'
} finally {
    foreach ($key in $environment.Keys) { [Environment]::SetEnvironmentVariable($key,$environment[$key],'Process') }
    Pop-Location
}
