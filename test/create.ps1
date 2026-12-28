param([switch]$External)
$ErrorActionPreference='Stop'
$work=New-Item -ItemType Directory "$PSScriptRoot/../build/$([guid]::NewGuid().ToString('N'))"
$exe=Join-Path $PSScriptRoot ../build/cli/lazykdbx.exe
$xc=Join-Path $PSScriptRoot ../build/tools/KeePassXC-2.8.0-x64/keepassxc-cli.exe
$pw='synthetic-create'
$environment=@{}
Push-Location $work
try {
    node "$PSScriptRoot/create.mjs" $work.FullName
    if ($LASTEXITCODE) {throw 'WASM create'}
    $pw,'different' | & $exe create native.kdbx 2>$null
    if ($LASTEXITCODE -ne 9 -or (Test-Path native.kdbx)) {throw 'confirmation'}
    $pw,$pw | & $exe create native.kdbx
    if ($LASTEXITCODE) {throw 'native create'}
    $hash=(Get-FileHash native.kdbx).Hash
    $pw,$pw | & $exe create native.kdbx 2>$null
    if ($LASTEXITCODE -ne 6 -or (Get-FileHash native.kdbx).Hash -ne $hash) {throw 'overwrite'}
    if ($External) {
        foreach ($key in 'XDG_CONFIG_HOME','XDG_CACHE_HOME','HOME','USERPROFILE','APPDATA','LOCALAPPDATA') {
            $environment[$key]=[Environment]::GetEnvironmentVariable($key,'Process')
            [Environment]::SetEnvironmentVariable($key,$work.FullName,'Process')
        }
        $v=$pw | & $xc show -q -s -a Password managed.kdbx Group/Inner/Changed
        if ($LASTEXITCODE -or $v -cne 'wasm-synthetic-value') {throw 'XC WASM edit'}
        'PASS KeePassXC read password from nested WASM-created groups'
    }
    foreach ($mode in 'native','wasm') {
        $path="$mode.kdbx"
        if ($External) {
            $null=$pw | & $xc ls -q $path
            if ($LASTEXITCODE) {throw "XC open $mode"}
        }
        $null=$pw | & $exe split $path $mode
        if ($LASTEXITCODE) {throw 'split'}
        $root=Get-ChildItem $mode -Directory|Where-Object Name -ne '.lazykdbx'
        $ref=Join-Path $root.FullName 'First.lkref'
        & $exe new $ref
        if ($LASTEXITCODE) {throw 'create draft'}
        $pw | & $exe sync $mode "$mode-added.kdbx"
        if ($LASTEXITCODE) {throw 'sync'}
        $uuid=(Get-Content -LiteralPath $ref -Raw).Substring(4,32)
        $pw,'first-synthetic' | & $exe edit "$mode-added.kdbx" $uuid Password "$mode-ready.kdbx"
        if ($LASTEXITCODE) {throw 'edit first'}
        if ($External) {
            $v=$pw | & $xc show -q -s -a Password "$mode-ready.kdbx" First
            if ($LASTEXITCODE -or $v -cne 'first-synthetic') {throw 'XC first'}
        }
        "PASS $mode empty database, split, first entry and password"
    }
    $rootId=($pw | & $exe tree native.kdbx)[0].Substring(1,32)
    $pw,'Folder' | & $exe add-group native.kdbx $rootId folder.kdbx
    if ($LASTEXITCODE) {throw 'add-group'}
    $folderId=($pw | & $exe tree folder.kdbx)[1].Substring(1,32)
    $pw,'Old' | & $exe add-entry folder.kdbx $folderId added.kdbx
    if ($LASTEXITCODE) {throw 'add-entry'}
    $entryId=($pw | & $exe tree added.kdbx)[2].Substring(1,32)
    $pw,'New' | & $exe rename added.kdbx $entryId renamed.kdbx
    if ($LASTEXITCODE) {throw 'rename'}
    $pw | & $exe recycle renamed.kdbx $entryId trash.kdbx
    if ($LASTEXITCODE) {throw 'recycle'}
    Start-Sleep -Milliseconds 1100 # KDBX timestamps use whole seconds
    $pw | & $exe move trash.kdbx $entryId $rootId moved.kdbx
    if ($LASTEXITCODE -or ($pw | & $exe get moved.kdbx $entryId Title) -cne 'New') {throw 'move'}
    $field='Extra & Field'
    $pw,'custom-value' | & $exe add-field moved.kdbx $entryId $field custom.kdbx
    if ($LASTEXITCODE) {throw 'add-field'}
    $pw,'duplicate' | & $exe add-field custom.kdbx $entryId $field duplicate.kdbx 2>$null
    if ($LASTEXITCODE -ne 5 -or (Test-Path duplicate.kdbx)) {throw 'duplicate field'}
    $pw | & $exe remove-field custom.kdbx $entryId Password standard.kdbx 2>$null
    if ($LASTEXITCODE -ne 2 -or (Test-Path standard.kdbx)) {throw 'remove standard field'}
    $pw | & $exe remove-field custom.kdbx $entryId $field removed.kdbx
    if ($LASTEXITCODE) {throw 'remove-field'}
    $pw | & $exe get removed.kdbx $entryId $field 2>$null
    if ($LASTEXITCODE -ne 5) {throw 'field still present'}
    $old=$pw | & $exe get removed.kdbx $entryId $field 3
    if ($LASTEXITCODE -or $old -cne 'custom-value') {throw 'read removed custom property'}
    $old=$pw | & $exe get removed.kdbx $entryId $field 2 2>$null
    if ($LASTEXITCODE -ne 5 -or $old) {throw 'missing custom property fell back to another version'}
    $pw | & $exe restore removed.kdbx $entryId 3 recovered.kdbx
    if ($LASTEXITCODE -or ($pw | & $exe get recovered.kdbx $entryId $field) -cne 'custom-value') {throw 'restore custom'}
    'PASS native custom field and history restore'
    'PASS native tree, add-group, add-entry, rename, recycle, move back'
    if ($External) {
        $v=$pw | & $xc show -q -s -a Password recycled.kdbx 'Recycle Bin/Changed'
        if ($LASTEXITCODE -or $v -cne 'wasm-synthetic-value') {throw 'XC recycle'}
        $v=$pw | & $xc show -q -s -a Title moved.kdbx New
        if ($LASTEXITCODE -or $v -cne 'New') {throw 'XC moved'}
        powershell.exe -NoProfile -File "$PSScriptRoot/verify-moves.ps1" -Directory $work.FullName
        if ($LASTEXITCODE) {throw 'KeePass metadata'}
        'PASS KeePassXC recovered WASM trashed password and native restored title'
    }
} finally {
    foreach ($key in $environment.Keys) {[Environment]::SetEnvironmentVariable($key,$environment[$key],'Process')}
    Pop-Location
}
