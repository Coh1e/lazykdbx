# PowerShell 7. Optional portable tools stay under build/tools.
param([switch]$External,[switch]$WebDav)
$ErrorActionPreference='Stop'
$source=Get-ChildItem "$PSScriptRoot/../build" -Directory | Where-Object {
    $_.Name -match '^[a-f0-9]{32}$' -and (Test-Path "$_/input.kdbx") -and (Test-Path "$_/output.kdbx")
} | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (!$source) { throw 'Run test/roundtrip.ps1 first' }
$work=New-Item -ItemType Directory "$PSScriptRoot/../build/$([guid]::NewGuid().ToString('N'))"
$exe=Join-Path $PSScriptRoot ../build/cli/lazykdbx.exe
$xc=Join-Path $PSScriptRoot ../build/tools/KeePassXC-2.8.0-x64/keepassxc-cli.exe
$br=Join-Path $PSScriptRoot ../build/tools/x86_64-pc-windows-gnu/broot.exe
$original=@{}
function Test-DelayedReference($Dav,[string]$Path,[string]$Id) {
    $info=[Diagnostics.ProcessStartInfo]::new("$PSScriptRoot/../build/cli/share_pause.exe","share sample.kdbx 2")
    $info.WorkingDirectory=$work.FullName
    $info.UseShellExecute=$false
    $info.CreateNoWindow=$true
    $info.RedirectStandardInput=$info.RedirectStandardOutput=$info.RedirectStandardError=$true
    $info.StandardInputEncoding=[Text.UTF8Encoding]::new($false)
    $broker=[Diagnostics.Process]::Start($info)
    $client=$null
    try {
        $broker.StandardInput.WriteLine('synthetic-only')
        foreach ($expected in 'Password:','Sharing') {
            $line=$broker.StandardError.ReadLineAsync()
            if (!$line.Wait(5000) -or $line.Result -cne $expected) {throw "missing $expected"}
        }
        $clock=[Diagnostics.Stopwatch]::StartNew()
        $info.Arguments='open sample.kdbx "'+$Path+'" UserName --expect '+$Id
        $info.Environment['LK_TEST_ERASE_OUTPUT']='1'
        $client=[Diagnostics.Process]::Start($info)
        $line=$client.StandardError.ReadLineAsync()
        if (!$line.Wait(3000) -or $line.Result -cne 'Pending') {throw 'missing output pause'}
        $Dav.StandardInput.WriteLine('d')
        foreach ($expected in 'INVALIDATE 0','DELAY','RESUME') {
            do {
                $line=$Dav.StandardOutput.ReadLineAsync()
                if (!$line.Wait(6500) -or !$line.Result) {throw "missing $expected"}
            } until ($line.Result -ceq $expected)
            if ($expected -eq 'INVALIDATE 0') {$client.StandardInput.WriteLine('!')}
            if ($expected -eq 'DELAY') {
                if ($clock.ElapsedMilliseconds -ge 1800) {throw 'late GET'}
                if (!$broker.WaitForExit(3000) -or $broker.ExitCode) {throw 'broker did not lock'}
                $locked=$clock.ElapsedMilliseconds
                $wipe=$client.StandardError.ReadLineAsync()
                if (!$wipe.Wait(1000) -or $wipe.Result -cne 'Erased sealed output') {throw 'expected ciphertext wipe'}
                $erased=$clock.ElapsedMilliseconds
                if ($client.WaitForExit(1200)) {$finished=$clock.ElapsedMilliseconds} else {$finished=0}
            }
        }
        if (!$client.WaitForExit(3000) -or $client.ExitCode -ne 7 -or $client.StandardOutput.ReadToEnd().Length) {
            throw "delayed reference exit=$($client.ExitCode)"
        }
        if (!$finished) {$finished=$clock.ElapsedMilliseconds}
        "PASS WebClient GET stalled 4500 ms, locked=$locked ms, erase observed=$erased ms, client=$finished ms, no field"
    } finally {
        foreach ($p in $client,$broker) {
            if ($p) {
                if (!$p.HasExited) {$p.Kill()}
                $p.Dispose()
            }
        }
    }
}
function Test-RemoteWindow([string]$Path,[string]$Expected,[string]$Id,[bool]$Manual) {
    $ttl=if ($Manual) {30} else {4}
    $info=[Diagnostics.ProcessStartInfo]::new($exe,"watch sample.kdbx $ttl")
    $info.WorkingDirectory=$work.FullName
    $info.UseShellExecute=$false
    $info.CreateNoWindow=$true
    $info.RedirectStandardInput=$info.RedirectStandardOutput=$info.RedirectStandardError=$true
    $info.StandardInputEncoding=[Text.UTF8Encoding]::new($false)
    $broker=[Diagnostics.Process]::Start($info)
    $first=$held=$null
    try {
        $line=$broker.StandardError.ReadLineAsync()
        if (!$line.Wait(5000) -or $line.Result -cne 'Waiting') {throw 'watch did not start'}
        $held=[IO.File]::OpenRead($Path)
        if ($held.Length -ne 37) {throw 'wrong public size'}
        $line=$broker.StandardError.ReadLineAsync()
        if ($line.Wait(250)) {throw 'public access triggered watch'}
        $info.Arguments='open sample.kdbx "'+$Path+'" UserName'
        $first=[Diagnostics.Process]::Start($info)
        $first.StandardInput.Close()
        if (!$line.Wait(5000) -or $line.Result -cne 'Password:') {throw 'missing prompt'}
        $out=$null | & $exe open sample.kdbx $Path UserName 2>$null
        if ($LASTEXITCODE -ne 6 -or $null -ne $out -or $first.HasExited) {throw 'pending request isolation'}
        $broker.StandardInput.WriteLine('synthetic-only')
        $line=$broker.StandardError.ReadLineAsync()
        if (!$line.Wait(5000) -or $line.Result -cne 'Sharing') {throw 'missing Sharing'}
        $clock=[Diagnostics.Stopwatch]::StartNew()
        if (!$first.WaitForExit(5000) -or $first.ExitCode -or
            $first.StandardOutput.ReadToEnd() -cne $Expected) {throw 'initial UNC request failed'}
        foreach ($delay in 0,2200) {
            if ($delay) {Start-Sleep -Milliseconds $delay}
            $out=$null | & $exe open sample.kdbx $Path UserName --expect $Id
            if ($LASTEXITCODE -or $out -cne $Expected) {throw 'shared UNC open failed'}
        }
        if ($Manual) {
            & $exe lock sample.kdbx
            if ($LASTEXITCODE) {throw 'manual lock failed'}
        }
        $line=$broker.StandardError.ReadLineAsync()
        if (!$line.Wait(2500) -or $line.Result -cne 'Locked') {throw 'lock not observed'}
        $elapsed=$clock.ElapsedMilliseconds
        if (!$Manual -and ($elapsed -lt 3800 -or $elapsed -gt 5200)) {throw "expiry $elapsed ms"}
        $bytes=[byte[]]::new(37)
        $held.ReadExactly($bytes,0,$bytes.Length)
        if ([Text.Encoding]::ASCII.GetString($bytes) -cne "LK1 $Id`n" -or $held.ReadByte() -ne -1) {
            throw 'retained handle contents changed'
        }
        if ([IO.File]::ReadAllText($Path) -cne "LK1 $Id`n") {throw 'reference unavailable while locked'}
        if (!$Manual) {
            $line=$broker.StandardError.ReadLineAsync()
            if (!$line.Wait(2000) -or $line.Result -cne 'Waiting') {throw 'watch did not reset'}
            $first.Dispose()
            $first=[Diagnostics.Process]::Start($info)
            $first.StandardInput.Close()
            $line=$broker.StandardError.ReadLineAsync()
            if (!$line.Wait(5000) -or $line.Result -cne 'Password:' -or $first.HasExited) {throw 'no fresh prompt'}
            & $exe lock sample.kdbx
            if ($LASTEXITCODE -or !$first.WaitForExit(5000) -or !$first.ExitCode -or
                $first.StandardOutput.ReadToEnd().Length) {throw 'pending client not revoked'}
        }
        if (!$broker.WaitForExit(2500) -or $broker.ExitCode) {throw 'watch did not stop'}
        $out=$null | & $exe open sample.kdbx $Path UserName 2>$null
        if ($LASTEXITCODE -ne 6 -or $null -ne $out) {throw "post-lock open result $LASTEXITCODE"}
        "PASS public UNC reference readable, local field denied, manual=$Manual elapsed=$elapsed ms"
    } finally {
        if ($held) {$held.Dispose()}
        if ($first) {
            if (!$first.HasExited) {$first.Kill()}
            $first.Dispose()
        }
        if (!$broker.HasExited) {$broker.Kill()}
        $broker.Dispose()
    }
}
Push-Location $work
try {
    foreach ($key in 'XDG_CONFIG_HOME','XDG_CACHE_HOME','XDG_DATA_HOME','HOME','USERPROFILE','APPDATA','LOCALAPPDATA') {
        $original[$key]=[Environment]::GetEnvironmentVariable($key,'Process')
        [Environment]::SetEnvironmentVariable($key,$work.FullName,'Process')
    }
    Copy-Item "$source/input.kdbx" sample.kdbx
    if ($External) {
        'synthetic-only'| & $xc mkdir -q sample.kdbx Demo
        if ($LASTEXITCODE) {throw 'KeePassXC mkdir'}
        'synthetic-only','entry-only'| & $xc add -q -p -u sample-user sample.kdbx Demo/Example
        if ($LASTEXITCODE) {throw 'KeePassXC add'}
    }
    $before=(Get-FileHash sample.kdbx).Hash
    'incorrect'| & $exe index sample.kdbx Locked 2>$null
    if ($LASTEXITCODE -ne 3 -or (Test-Path Locked)) {throw 'output without authentication'}
    'synthetic-only' | & $exe index sample.kdbx Names
    if ($LASTEXITCODE) {throw 'index failed'}
    'synthetic-only' | & $exe index sample.kdbx Names 2>$null
    if ($LASTEXITCODE -ne 6) {throw 'existing directory not rejected'}
    $files=Get-ChildItem Names -File -Recurse
    $dups=@($files|Where-Object Name -Like 'same *')
    if ($dups.Count -ne 2) {throw 'duplicate titles or history mismatch'}
    $users=foreach ($item in $dups) {
        'synthetic-only' | & $exe open sample.kdbx $item.FullName UserName
        if ($LASTEXITCODE) {throw 'open by UUID failed'}
    }
    if (($users|Sort-Object) -join ',' -cne 'first,second') {throw 'identity mismatch'}
    $expectedId=[IO.File]::ReadAllText($dups[0].FullName).Substring(4,32)
    $value='synthetic-only' | & $exe open sample.kdbx $dups[0].FullName UserName --expect $expectedId
    if ($LASTEXITCODE -or $value -cne $users[0]) {throw 'expected UUID rejected'}
    foreach ($bad in $expectedId,'short',('g'*32)) {
        $value='synthetic-only' | & $exe open sample.kdbx $dups[1].FullName UserName --expect $bad 2>$null
        if ($LASTEXITCODE -ne 1 -or $null -ne $value) {throw 'expected UUID not enforced'}
    }
    if ($WebDav) {
        '{}'|Set-Content conf.hjson
        for ($i=0;$i -lt 2;$i++) {
            $id=[IO.File]::ReadAllText($dups[$i].FullName).Substring(4,32)
            $next=[IO.File]::ReadAllText($dups[1-$i].FullName).Substring(4,32)
            $info=[Diagnostics.ProcessStartInfo]::new("$PSScriptRoot/../build/webdav.exe","--ref $id $next")
            $info.UseShellExecute=$false
            $info.RedirectStandardInput=$info.RedirectStandardOutput=$true
            $info.CreateNoWindow=$true
            $server=[Diagnostics.Process]::Start($info)
            try {
                do {
                    $line=$server.StandardOutput.ReadLine()
                    if ($null -eq $line) {throw 'WebDAV connection failed'}
                } until ($line.StartsWith('READY '))
                $remote=$line.Substring(6)
                if ($remote -cnotmatch '^\\\\127\.0\.0\.1@\d+\\DavWWWRoot\\lk\d+-\d+$') {throw 'unexpected test location'}
                foreach ($tool in 'fzf','broot') {
                    $pick=if ($tool -eq 'fzf') {
                        Get-ChildItem -LiteralPath $remote -File | ForEach-Object FullName | fzf --no-multi --filter=control
                    } else {
                        & $br --conf "$work/conf.hjson" --cmd 'control;:pp' $remote 2>$null
                    }
                    if ($LASTEXITCODE -or $pick -isnot [string]) {throw "$tool UNC selection failed"}
                    if ($pick.EndsWith([char]0)) {
                        "$tool returned a NUL terminator"
                        $pick=$pick.Substring(0,$pick.Length-1)
                    }
                    if (![string]::Equals($pick,"$remote\control.lkref",[StringComparison]::Ordinal)) {throw 'noncanonical path'}
                    $value='synthetic-only' | & $exe open sample.kdbx "$pick" UserName
                    if ($LASTEXITCODE -or $value -cne $users[$i]) {throw "$tool UNC UUID mismatch"}
                    "PASS WebDAV public reference -> $tool -> local KDBX duplicate $i"
                }
                Test-RemoteWindow $pick $users[$i] $id ($i -eq 1)
                $retained=if (!$i) {[IO.File]::OpenRead($pick)}
                try {
                    $server.StandardInput.WriteLine('r')
                    do {
                        $line=$server.StandardOutput.ReadLineAsync()
                        if (!$line.Wait(5000) -or !$line.Result -or $line.Result -eq 'FAILED') {throw 'HTTP change failed'}
                    } until ($line.Result -eq 'ROTATED')
                    $value='synthetic-only' | & $exe open sample.kdbx "$pick" UserName
                    if ($LASTEXITCODE -or $users -cnotcontains $value) {throw 'unexpected post-change result'}
                    "HTTP changed, held=$($null -ne $retained) C reader stale=$($value -ceq $users[$i])"
                } finally {
                    if ($retained) {$retained.Dispose()}
                }
                $value='synthetic-only' | & $exe open sample.kdbx "$pick" UserName
                if ($LASTEXITCODE -or $users -cnotcontains $value) {throw 'unexpected after release'}
                "after release stale=$($value -ceq $users[$i])"
                $checked='synthetic-only' | & $exe open sample.kdbx $pick UserName --expect $next 2>$null
                if (!(($LASTEXITCODE -eq 1 -and $null -eq $checked) -or
                      ($LASTEXITCODE -eq 0 -and $checked -ceq $users[1-$i]))) {throw 'stale identity accepted'}
                "expected replacement exit=$LASTEXITCODE"
                $server.StandardInput.WriteLine('i')
                do {
                    $line=$server.StandardOutput.ReadLineAsync()
                    if (!$line.Wait(5000) -or !$line.Result) {throw 'invalidate timeout'}
                } until ($line.Result.StartsWith('INVALIDATE '))
                $line.Result
                $value='synthetic-only' | & $exe open sample.kdbx $pick UserName --expect $next
                if ($LASTEXITCODE -or $value -cne $users[1-$i]) {throw 'replacement not observed after invalidate'}
                if (!$i) {Test-DelayedReference $server $pick $next}
            } finally {
                if (!$server.HasExited) {$server.StandardInput.WriteLine('q')}
                $report=$server.StandardOutput.ReadToEnd()
                $server.WaitForExit()
                $exit=$server.ExitCode
                $server.Dispose()
                if ($exit -or $report -notmatch 'disconnect=0\b') {throw 'WebDAV connection or cleanup failed'}
                $report
            }
        }
    }
    foreach ($item in $files) {
        if ($item.Length -ne 37 -or [IO.File]::ReadAllText($item.FullName) -cnotmatch '^LK1 ([0-9a-f]{32})\n\z' -or
            !$item.Name.Contains($Matches[1])) { throw 'unexpected marker data' }
    }
    'invalid'|Set-Content invalid.lkref
    'synthetic-only'| & $exe open sample.kdbx invalid.lkref Password 2>$null
    if ($LASTEXITCODE -ne 1) {throw 'invalid marker accepted'}
    [void][IO.Directory]::CreateDirectory("$work/Swapped")
    $misleading=Join-Path "$work/Swapped" $dups[0].Name
    [IO.File]::Copy($dups[1].FullName,$misleading)
    $invalid=& $exe refs Swapped 2>$null
    if ($LASTEXITCODE -ne 1 -or $invalid) {throw 'inconsistent listing accepted'}
    $invalid='synthetic-only' | & $exe open sample.kdbx $misleading UserName 2>$null
    if ($LASTEXITCODE -ne 1 -or $invalid) {throw 'inconsistent reference accepted'}
    foreach ($alias in "$misleading.","$misleading ",('{0}::$DATA' -f $misleading)) {
        $invalid='synthetic-only' | & $exe open sample.kdbx $alias UserName 2>$null
        if ($LASTEXITCODE -ne 1 -or $invalid) {throw 'normalized inconsistent reference accepted'}
    }
    $renamed=Join-Path $work '普通改名.lkref'
    [IO.File]::Copy($dups[0].FullName,$renamed)
    $value='synthetic-only' | & $exe open sample.kdbx $renamed UserName
    if ($LASTEXITCODE -or $value -cne $users[0]) {throw 'legitimate rename rejected'}
    $alternate=$renamed+':other.lkref'
    [IO.File]::WriteAllBytes($alternate,[IO.File]::ReadAllBytes($dups[1].FullName))
    $invalid='synthetic-only' | & $exe open sample.kdbx $alternate UserName 2>$null
    if ($LASTEXITCODE -ne 1 -or $invalid) {throw 'alternate stream treated as reference'}
    'PASS resolved name checked, Unicode rename preserved, alternate stream excluded'
    'PASS names only, exclusive creation, no history duplicates, malformed and swapped reference denied'
    $refs=@(& $exe refs 'Names\')
    if ($LASTEXITCODE -or $refs.Count -ne $files.Count) {throw 'public names'}
    foreach ($file in $files) {
        $id=[IO.File]::ReadAllText($file.FullName).Substring(4,32)
        $rel=[IO.Path]::GetRelativePath("$work/Names",$file.FullName)
        if ($refs -cnotcontains "$id`t$rel") {throw 'incorrect public path or UUID'}
    }
    New-Item -ItemType Directory -Path 'Scratch/.lazykdbx','Scratch/中文 & Group' | Out-Null
    Copy-Item invalid.lkref Scratch/.lazykdbx/ignore.lkref
    Copy-Item invalid.lkref Scratch/ignore.txt
    & $exe new 'Scratch/中文 & Group/草稿.lkref'
    $row=& $exe refs Scratch
    if ($LASTEXITCODE -or $row -cnotmatch '^[0-9a-f]{32}\t中文 & Group\\草稿\.lkref$') {throw 'locked draft'}
    Copy-Item invalid.lkref Scratch/invalid.lkref
    $invalid=& $exe refs Scratch 2>$null
    if ($LASTEXITCODE -ne 1 -or $invalid) {throw 'partial listing after invalid reference'}
    'PASS public UUID and relative paths, Unicode draft, metadata excluded, invalid marker fails without output'
    if ($External) {
        '{}'|Set-Content conf.hjson
        $tree=& $br --conf "$work/conf.hjson" --cmd ':pt' Names 2>$null |Out-String
        if ($LASTEXITCODE -or $tree -notmatch 'Demo' -or $tree -notmatch 'Example' -or
            $tree -match 'entry-only|sample-user') {throw 'broot output'}
        $ref=$files | Where-Object Name -Like 'Example *'
        $expected='synthetic-only'| & $xc show -q -s -a Password sample.kdbx Demo/Example
        $selected=& $br --conf "$work/conf.hjson" --cmd 'Example;:pp' Names 2>$null
        if ($LASTEXITCODE -or [IO.Path]::GetFullPath($selected) -cne $ref.FullName) {throw 'broot selection'}
        $value='synthetic-only'| & $exe open sample.kdbx $selected Password
        if ($LASTEXITCODE -or $value -cne 'entry-only' -or $value -cne $expected) {throw 'field mismatch'}
        'PASS KeePassXC -> C index -> broot locked tree -> C open compared with KeePassXC'
    }
    if ((Get-FileHash sample.kdbx).Hash -ne $before) {throw 'source changed'}
} finally {
    foreach ($key in $original.Keys) { [Environment]::SetEnvironmentVariable($key,$original[$key],'Process') }
    Pop-Location
}
