# Only use fixtures produced by test/reader.ps1. No personal vault path accepted.
param([switch]$Realtime,[switch]$Console,[switch]$Fzf)
$ErrorActionPreference='Stop'
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run the session checks with a non-elevated token'
}
$source=Get-ChildItem "$PSScriptRoot/../build" -Directory | Where-Object {
    $_.Name -match '^[a-f0-9]{32}$' -and (Test-Path "$_/AES.kdbx") -and (Test-Path "$_/ID.kdbx")
} | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (!$source) { throw 'Run test/reader.ps1 first' }
$work=New-Item -ItemType Directory "$PSScriptRoot/../build/$([guid]::NewGuid().ToString('N'))"
Copy-Item "$PSScriptRoot/../build/cli/lazykdbx.exe" $work
Copy-Item "$source/AES.kdbx" "$work/sample.kdbx"
if ($Console) {
    $probe=Join-Path $work windows_console.exe
    gcc -std=c11 -O2 -Wall -Wextra -Werror -static "$PSScriptRoot/windows_console.c" -o $probe
    if ($LASTEXITCODE) { throw 'Console test build failed' }
    Push-Location $work
    try {
        & $probe
        if ($LASTEXITCODE) { throw 'Console test failed' }
        'synthetic-密' | & ./lazykdbx.exe index sample.kdbx Names
        if ($LASTEXITCODE) {throw 'Cannot build public reference fixture'}
        $refs=@(Get-ChildItem Names -Recurse -Filter '*.lkref')
        if ($refs.Count -ne 2) {throw 'Expected two synthetic references'}
        foreach ($case in 'swap-ref','move-ref','history-ref','same-ref') {
            $folder=New-Item -ItemType Directory -Path $case
            Copy-Item ./sample.kdbx,./lazykdbx.exe $folder
            Copy-Item -LiteralPath $refs[0].FullName -Destination "$folder/selected.lkref"
            Copy-Item -LiteralPath $refs[1].FullName -Destination "$folder/alternate.lkref"
            Push-Location $folder
            try {
                & $probe "--$case"
                if ($LASTEXITCODE) {throw "Console $case failed"}
            } finally {Pop-Location}
        }
    } finally { Pop-Location }
}
$info=[Diagnostics.ProcessStartInfo]::new("$work/lazykdbx.exe")
$info.UseShellExecute=$false
$info.WorkingDirectory=$work.FullName
$info.Environment['PATH']="$env:SystemRoot\System32"
$info.RedirectStandardInput=$info.RedirectStandardOutput=$info.RedirectStandardError=$true
$info.StandardInputEncoding=[Text.UTF8Encoding]::new($false)
$info.Arguments='session sample.kdbx'
if (!$Realtime) { $info.Arguments+=' 3' }
$p=[Diagnostics.Process]::Start($info)
function Send-Line($Line) { $p.StandardInput.WriteLine($Line) }
function Expect-Status($Expected) {
    $task=$p.StandardError.ReadLineAsync()
    if (!$task.Wait(10000)) { throw "timeout waiting for $Expected" }
    $line=$task.Result
    if ($line -cnotlike $Expected) { throw "expected $Expected, got $line" }
    if ($line -cmatch '^OK ([0-9]+)$') {
        $buf=[byte[]]::new([int]$Matches[1])
        $p.StandardOutput.BaseStream.ReadExactly($buf,0,$buf.Length)
        return [Text.Encoding]::UTF8.GetString($buf)
    }
}
function Unlock-List {
    Send-Line list
    Expect-Status 'Password:'
    Send-Line 'synthetic-密'
    Expect-Status 'OK *'
}
try {
    Expect-Status 'Ready:*'
    Send-Line status
    Expect-Status Locked
    Send-Line list
    Expect-Status 'Password:'
    Send-Line wrong
    Expect-Status 'Authentication failed'
    Send-Line status
    Expect-Status Locked
    $rows=(Unlock-List).TrimEnd().Split([char]10)
    $watch=[Diagnostics.Stopwatch]::StartNew()
    if ($rows.Count -ne 2) { throw 'expected two entries' }
    $first=$rows[0].Substring(0,32)
    $second=$rows[1].Substring(0,32)
    if ($Fzf) {
        $second=& "$PSScriptRoot/select_fixture.ps1" -Rows $rows -Index 1
    }
    Send-Line "get $first Password"
    if ((Expect-Status 'OK *') -cne 'current-1-密') { throw 'first entry mismatch' }
    $seconds=if ($Realtime) {900} else {3}
    "PASS authenticated first read, testing fixed window $seconds s"
    Start-Sleep -Milliseconds ($seconds*600)
    Send-Line "get $second Password"
    if ((Expect-Status 'OK *') -cne 'current-2-密') { throw 'second entry mismatch' }
    if ($Realtime) {
        Start-Sleep -Milliseconds (898000-$watch.ElapsedMilliseconds)
        Send-Line status
        Expect-Status Unlocked
    }
    Start-Sleep -Milliseconds ($seconds*1000+250-$watch.ElapsedMilliseconds)
    Send-Line status
    Expect-Status Locked
    "PASS expired without renewal at $($watch.ElapsedMilliseconds) ms"
    $null=Unlock-List
    Send-Line lock
    Expect-Status Locked
    $null=Unlock-List
    # A separate process must not inherit the first session or see its output.
    $peer=[Diagnostics.Process]::Start($info)
    try {
        $peer.StandardInput.WriteLine('list')
        $peer.StandardInput.WriteLine('incorrect')
        $peer.StandardInput.WriteLine('quit')
        $peer.StandardInput.Close()
        if (!$peer.WaitForExit(5000) -or $peer.ExitCode -or
            $peer.StandardOutput.ReadToEnd().Length -or
            $peer.StandardError.ReadToEnd() -cnotmatch 'Authentication failed') {
            throw 'Session isolation failed'
        }
    } finally {
        if (!$peer.HasExited) { $peer.Kill() }
        $peer.Dispose()
    }
    Send-Line "get $second Missing"
    Expect-Status 'Field missing or ambiguous'
    Send-Line "get $second Password"
    if ((Expect-Status 'OK *') -cne 'current-2-密') { throw 'first process lost its session' }
    'PASS process isolation and missing field without session loss'
    Copy-Item "$source/AES.kdbx" "$work/replacement.kdbx"
    [IO.File]::Move("$work/replacement.kdbx","$work/sample.kdbx",$true)
    Send-Line list
    Expect-Status 'Vault changed'
    $null=Unlock-List
    [IO.File]::WriteAllBytes("$work/sample.kdbx",[IO.File]::ReadAllBytes("$source/ID.kdbx"))
    Send-Line list
    Expect-Status 'Vault changed'
    $null=Unlock-List
    Send-Line quit
    if (!$p.WaitForExit(5000) -or $p.ExitCode -or $p.StandardOutput.ReadToEnd().Length) {
        throw 'process exit or unexpected output'
    }
    'PASS reauthentication, lock, identical replacement, in-place rewrite and Argon2id reopen'
} finally {
    $p.StandardInput.Close()
    if (!$p.WaitForExit(3000)) { $p.Kill() }
    $p.Dispose()
}

$null='synthetic-密' | & "$work/lazykdbx.exe" split "$source/AES.kdbx" "$work/Store"
if ($LASTEXITCODE) {throw 'session split'}
$info.Arguments='session Store'
$p=[Diagnostics.Process]::Start($info)
try {
    Expect-Status 'Ready:*'
    $id=(Unlock-List).Substring(0,32)
    $headPath="$work/Store/.lazykdbx/HEAD"
    [IO.File]::Copy($headPath,"$work/next-head")
    [IO.File]::Move("$work/next-head",$headPath,$true)
    Send-Line "get $id Password"
    Expect-Status 'Vault changed'
    Send-Line status
    Expect-Status Locked
    $null=Unlock-List
    Send-Line quit
    if (!$p.WaitForExit(5000) -or $p.ExitCode -or $p.StandardOutput.ReadToEnd().Length) {throw 'session HEAD'}
    'PASS directory session invalidated by byte-identical HEAD replacement, reauthentication required'
} finally {
    if (!$p.HasExited) {$p.Kill()}
    $p.Dispose()
}

# A partial output has no length frame. Do not accept another command on the same stream.
Copy-Item "$source/AES.kdbx" "$work/blocked.kdbx"
$info.Arguments='session blocked.kdbx 2'
$p=[Diagnostics.Process]::Start($info)
try {
    Expect-Status 'Ready:*'
    $id=(Unlock-List).Substring(0,32)
    Send-Line "get $id Long"
    $head=[byte[]]::new(1)
    $read=$p.StandardOutput.BaseStream.ReadAsync($head,0,1)
    if (!$read.Wait(3000) -or $read.Result -ne 1 -or $head[0] -ne 121) {throw 'no partial output'}
    Send-Line status
    Expect-Status 'Session expired'
    if (!$p.WaitForExit(3000) -or $p.ExitCode -ne 7 -or $p.StandardError.ReadToEnd().Length) {
        throw 'partial response did not close session'
    }
    if ($p.StandardOutput.ReadToEnd().Length -ge 100002) {throw 'whole blocked field delivered'}
    'PASS unfinished pipe response closes session without mixing later commands'
} finally {
    if (!$p.HasExited) { $p.Kill() }
    $p.Dispose()
}

# Test the exact release boundary separately from the unmodified real-time executable.
cmake --build "$PSScriptRoot/../build/cli" --target session_clock
if ($LASTEXITCODE) { throw 'Clock probe build failed' }
$info.FileName=Join-Path $PSScriptRoot '../build/cli/session_clock.exe'
$info.Arguments='session sample.kdbx'
$p=[Diagnostics.Process]::Start($info)
try {
    Expect-Status 'Ready:*'
    $id=(Unlock-List).Substring(0,32)
    Send-Line "get $id Password"
    if ((Expect-Status 'OK *') -cne 'current-1-密') { throw '899999 ms' }
    Send-Line "get $id Password"
    Expect-Status 'Session expired'
    Send-Line status
    Expect-Status Locked
    $null=Unlock-List
    Send-Line quit
    if (!$p.WaitForExit(5000) -or $p.ExitCode -or $p.StandardOutput.ReadToEnd().Length) {
        throw 'clock probe failed or expired field was released'
    }
    'PASS real KDBX: 899999 ms allowed, crossing to 900000 after parsing denied, key wiped'
} finally {
    $p.StandardInput.Close()
    if (!$p.WaitForExit(3000)) { $p.Kill() }
    $p.Dispose()
}
