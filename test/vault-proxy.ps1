# Synthetic KeePass fixtures produced by reader.ps1.
param([switch]$View,[switch]$SeparateGroups,[switch]$Results,[switch]$Twins)
if ($Twins) {$SeparateGroups=$true}
if ($Results) {$View=$true}
$ErrorActionPreference='Stop'
$root=Join-Path $PSScriptRoot '..'
$folder=Get-ChildItem "$root/build" -Directory | Where-Object {
    $_.Name -match '^[a-f0-9]{32}$' -and
    (Test-Path "$_/AES.kdbx") -and (Test-Path "$_/ID.kdbx") -and (Test-Path "$_/D.kdbx")
} | Select-Object -First 1
if (!$folder) {throw 'Run reader.ps1 first'}
cmake --build "$root/build/cli" --target vault_proxy lazykdbx
if ($LASTEXITCODE) {throw 'Build failed'}
$work=New-Item -ItemType Directory -Path "$root/build/$([guid]::NewGuid().ToString('N'))"
Copy-Item "$root/build/cli/vault_proxy.exe" $work
$OutputEncoding=[Text.UTF8Encoding]::new($false)
foreach ($mode in 'AES','D','ID') {
    $source=Join-Path $folder.FullName "$mode.kdbx"
    $rows='synthetic-密' | & "$root/build/cli/lazykdbx.exe" list $source
    if ($LASTEXITCODE -or $rows.Count -ne 2 -or $rows[0] -notmatch '^([a-f0-9]{32})\t') {throw 'Fixture list'}
    $uuid=$Matches[1]
    if ($rows[1] -notmatch '^([a-f0-9]{32})\t' -or $Matches[1] -eq $uuid) {throw 'Second UUID'}
    $second=$Matches[1]
    $names=Join-Path $work.FullName "Names-$mode"
    'synthetic-密' | & "$root/build/cli/lazykdbx.exe" index $source $names
    if ($LASTEXITCODE) {throw 'Fixture index'}
    $rootGroup=Get-ChildItem -LiteralPath $names -Directory | Select-Object -First 1
    if (!$rootGroup) {throw 'Missing root group'}
    $null=[IO.Directory]::CreateDirectory((Join-Path $rootGroup.FullName '资料\空目录'))
    if ($SeparateGroups) {
        $leaf="same-名 [$second].lkref"
        $from=Join-Path $rootGroup.FullName $leaf
        $to=Join-Path $rootGroup.FullName '资料' $leaf
        [IO.File]::Move($from,$to)
    }
    if ($Twins) {
        [IO.File]::Move((Join-Path $rootGroup.FullName "same-名 [$uuid].lkref"),(Join-Path $rootGroup.FullName '同名.lkref'))
        [IO.File]::Move($to,(Join-Path $rootGroup.FullName '资料/同名.lkref'))
    }
    $refs=& "$root/build/cli/lazykdbx.exe" refs $names
    if ($LASTEXITCODE -or $refs.Count -ne 2) {throw 'Fixture refs'}
    foreach ($id in $uuid,$second) {
        if ($Twins) {
            if (!($refs -cmatch "^$id\t.*同名\.lkref$")) {throw 'Missing twin'}
            continue
        }
        if (!($refs -cmatch "^$id\t.*same-名 \[$id\]\.lkref$")) {throw 'Reference name or UUID'}
    }
    Copy-Item $source "$work/sample.kdbx" -Force
    foreach ($case in 'wrong','expire','replace') {
        $wrong=$case -eq 'wrong'
        $info=[Diagnostics.ProcessStartInfo]::new("$work/vault_proxy.exe")
        $info.WorkingDirectory=$work.FullName
        $info.UseShellExecute=$false
        $info.Environment['PATH']="$env:SystemRoot\System32"
        $info.Environment['LK_TEST_UUID']=$uuid
        $info.Environment['LK_TEST_SECOND']=$second
        $info.Environment['LK_TEST_NAMES']=$names
        $null=$info.Environment.Remove('LK_SPLIT_VIEW')
        $null=$info.Environment.Remove('LK_TWINS')
        if ($Twins) {$info.Environment['LK_TWINS']='1'}
        if ($SeparateGroups) {$info.Environment['LK_SPLIT_VIEW']='1'}
        $null=$info.Environment.Remove('LK_VAULT_VIEW')
        if ($View) {$info.Environment['LK_VAULT_VIEW']='1'}
        $null=$info.Environment.Remove('LK_VAULT_RESULTS')
        if ($Results) {$info.Environment['LK_VAULT_RESULTS']='1'}
        $null=$info.Environment.Remove('LK_TEST_WRONG')
        $null=$info.Environment.Remove('LK_TEST_REPLACE')
        if ($case -eq 'replace') {$info.Environment['LK_TEST_REPLACE']='1'}
        if ($wrong) {$info.Environment['LK_TEST_WRONG']='1'}
        $info.RedirectStandardInput=$true
        $info.StandardInputEncoding=$OutputEncoding
        $p=[Diagnostics.Process]::Start($info)
        try {
            $p.StandardInput.WriteLine($(if ($wrong) {'incorrect'} else {'synthetic-密'}))
            $p.StandardInput.Close()
            if ($case -eq 'replace') {
                $clock=[Diagnostics.Stopwatch]::StartNew()
                while (!(Test-Path "$work/snapshot.ready")) {
                    if ($p.HasExited -or $clock.ElapsedMilliseconds -gt 5000) {throw 'Snapshot handshake failed'}
                    Start-Sleep -Milliseconds 20
                }
                $moved=Join-Path $work.FullName "Moved-$mode"
                if ((Split-Path $names -Parent) -ne $work.FullName -or
                    (Split-Path $moved -Parent) -ne $work.FullName) {throw 'Unexpected fixture location'}
                [IO.Directory]::Move($names,$moved)
                [IO.File]::Move("$work/snapshot.ready","$work/snapshot.moved")
                while (!(Test-Path "$work/ready")) {
                    if ($p.HasExited -or $clock.ElapsedMilliseconds -gt 12000) {throw 'Replacement handshake failed'}
                    Start-Sleep -Milliseconds 20
                }
                [IO.File]::Copy($source,"$work/new.kdbx")
                [IO.File]::Move("$work/new.kdbx","$work/sample.kdbx",$true)
                [IO.File]::Move("$work/ready","$work/replaced")
            }
            if (!$p.WaitForExit(25000)) {$p.Kill($true);throw 'Timeout'}
            if ($p.ExitCode) {throw "$mode proxy exit $($p.ExitCode)"}
            if ($case -eq 'replace') {
                [IO.File]::Move("$work/replaced","$work/$mode.done")
                [IO.File]::Move("$work/snapshot.moved","$work/$mode.snapshot")
            }
        } finally {$p.Dispose()}
    }
    "PASS $mode KDBX proxy"
}
