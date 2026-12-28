param([switch]$Realtime,[switch]$Fzf,[switch]$WatchRealtime,[switch]$Peek,[switch]$AutoConsole,[switch]$PromptTimeout,[switch]$Peak,[switch]$ExpiryProbe,[switch]$DirectoryExpiry)
$ErrorActionPreference='Stop'
. "$PSScriptRoot/source-pins.ps1"
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run as ordinary user' }
$source=Get-ChildItem "$PSScriptRoot/../build" -Directory | Where-Object {
    $_.Name -match '^[a-f0-9]{32}$' -and (Test-Path "$_/AES.kdbx") -and (Test-Path "$_/ID.kdbx")
} | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (!$source) { throw 'Run test/reader.ps1 first' }
$work=New-Item -ItemType Directory "$PSScriptRoot/../build/$([guid]::NewGuid().ToString('N'))"
Copy-Item "$PSScriptRoot/../build/cli/lazykdbx.exe" $work
Copy-Item "$source/AES.kdbx" "$work/sample.kdbx"
Copy-Item "$source/ID.kdbx" "$work/other.kdbx"
function Start-Client($Arguments,$Exe='lazykdbx.exe',[switch]$DelaySource,[switch]$Measure,[switch]$PauseBlock,[switch]$PauseRead,[string]$Decode) {
    $info=[Diagnostics.ProcessStartInfo]::new("$work/$Exe")
    $info.WorkingDirectory=$work.FullName
    $info.Environment['PATH']="$env:SystemRoot\System32"
    $info.Arguments=$Arguments
    if ($Measure) {$info.Environment['LK_TEST_PEAK']='1'}
    if ($PauseBlock) {$info.Environment['LK_TEST_PAUSE_BLOCK']='1'}
    if ($PauseRead) {$info.Environment['LK_TEST_PAUSE_READ']='1'}
    if ($Decode -in 'INFLATE','XML') {$info.Environment['LK_TEST_PROGRESS']=$Decode}
    elseif ($Decode) {$info.Environment["LK_TEST_$Decode"]='1'}
    if ($DelaySource) {$info.Environment["LK_TEST_DELAY_SOURCE"]="1"}
    $info.UseShellExecute=$false
    $info.RedirectStandardInput=$info.RedirectStandardOutput=$info.RedirectStandardError=$true
    $info.StandardInputEncoding=$info.StandardOutputEncoding=[Text.UTF8Encoding]::new($false)
    [Diagnostics.Process]::Start($info)
}
function Check-Client($Arguments,$Code=0,$Exe='lazykdbx.exe',[string]$ExpectedError) {
    $client=Start-Client $Arguments $Exe
    try {
        $client.StandardInput.Close()
        $out=$client.StandardOutput.ReadToEndAsync()
        if (!$client.WaitForExit(5000)) {throw "timeout $Arguments"}
        $err=$client.StandardError.ReadToEnd()
        if ($ExpectedError -and $err -notmatch $ExpectedError) {throw "Unexpected diagnostic for $Arguments, $err"}
        if ($client.ExitCode -ne $Code -or ($Code -and $out.Result.Length)) {
            throw "$Arguments exit $($client.ExitCode) expected $Code, $err"
        }
        return $out.Result
    } finally {
        if (!$client.HasExited) {$client.Kill()}
        $client.Dispose()
    }
}
function Expect-Line($Expected) {
    $task=$server.StandardError.ReadLineAsync()
    if (!$task.Wait(5000)) {throw "Timeout waiting for $Expected"}
    if ($task.Result -cne $Expected) {throw "Expected $Expected, got $($task.Result)"}
}
function Authenticate {
    Expect-Line 'Password:'
    $server.StandardInput.WriteLine('synthetic-密')
    Expect-Line Sharing
}
function Close-HostProcess {
    if (!$server.HasExited) {$server.Kill()}
    $server.Dispose()
}
if ($Peak) {
    Copy-Item "$PSScriptRoot/../build/cli/share_pause.exe" $work
    $split=Start-Client 'split other.kdbx Store'
    try {
        $split.StandardInput.WriteLine('synthetic-密')
        $split.StandardInput.Close()
        if (!$split.WaitForExit(10000) -or $split.ExitCode) {throw 'Large split failed'}
    } finally {$split.Dispose()}
    foreach ($vault in 'other.kdbx','Store') {
        foreach ($verb in 'watch','share') {
            $server=Start-Client "$verb $vault" 'share_pause.exe' -PauseRead
            try {
                Expect-Line 'Read 65536'
                $null=Check-Client "lock $vault" 0 'share_pause.exe'
                $server.StandardInput.WriteLine('!')
                $server.StandardInput.Close()
                if (!$server.WaitForExit(5000) -or $server.ExitCode -or
                    $server.StandardOutput.ReadToEnd().Length -or $server.StandardError.ReadToEnd().Trim() -cne 'Locked') {
                    throw "Unexpected read or prompt after $verb $vault lock"
                }
                "PASS $verb $vault stops at first 64 KiB read after lock"
            } finally {Close-HostProcess}
        }
    }
    $server=Start-Client 'share other.kdbx' 'share_pause.exe'
    try {
        Authenticate
        $standard=Check-Client 'list other.kdbx' 0 'share_pause.exe'
        if ($standard.Trim().Split([char]10).Count -ne 2) {throw 'Incomplete standard read'}
        $null=Check-Client 'lock other.kdbx' 0 'share_pause.exe'
    } finally {Close-HostProcess}
    $server=Start-Client 'share Store' 'share_pause.exe'
    try {
        Authenticate
        $tot=(Get-Item "$work/other.kdbx").Length
        $max=(Get-ChildItem "$work/Store/.lazykdbx/objects" -File | Measure-Object Length -Maximum).Maximum
        if ($tot -le 1048576 -or $max -ge $tot) {throw 'Need multi-block fixture'}
        $paused=Start-Client 'list Store' 'share_pause.exe' -PauseRead
        try {
            $line=$paused.StandardError.ReadLineAsync()
            if (!$line.Wait(5000) -or $line.Result -cne 'Read 65536') {throw 'Client never reached large object'}
            $null=Check-Client 'lock Store' 0 'share_pause.exe'
            $paused.StandardInput.WriteLine('!')
            $paused.StandardInput.Close()
            if (!$paused.WaitForExit(5000) -or $paused.ExitCode -ne 7 -or
                $paused.StandardOutput.ReadToEnd().Length -or $paused.StandardError.ReadToEnd().Contains('Unexpected extra read')) {
                throw 'Client continued inside large object'
            }
            if (!$server.WaitForExit(5000)) {throw 'Host did not stop after lock'}
            Test-SourcePins Store $false
            'PASS receiving client stops mid-object without output'
        } finally {
            if (!$paused.HasExited) {$paused.Kill()}
            $paused.Dispose()
        }
    } finally {Close-HostProcess}
    $server=Start-Client 'share Store' 'share_pause.exe'
    try {
        Authenticate
        foreach ($i in 1..3) {
            $client=Start-Client 'list Store' 'share_pause.exe' -Measure
            try {
                $client.StandardInput.Close()
                if (!$client.WaitForExit(8000) -or $client.ExitCode -or
                    $client.StandardOutput.ReadToEnd() -cne $standard -or
                    $client.StandardError.ReadToEnd().Trim() -notmatch '^peak=(\d+)$') {throw 'Peak sample'}
                "directory bytes=$tot largest=$max client locked bytes=$($Matches[1])"
                if ([long]$Matches[1] -gt $max+32768) {throw 'Client retained more than one ciphertext block plus fixture overhead'}
            } finally {$client.Dispose()}
        }
        $null=Check-Client 'lock Store' 0 'share_pause.exe'
    } finally {Close-HostProcess}
    return
}
if ($AutoConsole -or $PromptTimeout) {
    $server=Start-Client 'index sample.kdbx Names'
    try {
        $server.StandardInput.WriteLine('synthetic-密')
        $server.StandardInput.Close()
        if (!$server.WaitForExit(6000) -or $server.ExitCode) {throw 'Index failed'}
    } finally {Close-HostProcess}
    $null=Check-Client 'links-auto sample.kdbx Names Password Auto Place'
    $explorer=New-Object -ComObject Shell.Application
    $folder=$explorer.NameSpace((Join-Path $work.FullName 'Place'))
    $pending=[Collections.Generic.Queue[object]]::new()
    $pending.Enqueue($folder)
    $found=@(while ($pending.Count) {
        foreach ($item in $pending.Dequeue().Items()) {
            if ($item.IsLink) { $item.Path }
            elseif ($item.IsFolder) { $pending.Enqueue($item.GetFolder) }
        }
    })
    $expected=@(Get-ChildItem "$work/Auto" -Recurse -Filter '*.lnk' | ForEach-Object {$_.FullName})
    if (!$found.Count -or (Compare-Object $expected $found)) {throw 'Shell location did not expose automatic links'}
    'PASS Shell location reaches all automatic entry links while locked'
    $shortcut=Get-Item -LiteralPath $found[0]
    if (!$shortcut) {throw 'Missing automatic link'}
    if ($PromptTimeout) {
        $argsView=(New-Object -ComObject WScript.Shell).CreateShortcut($shortcut.FullName).Arguments
        foreach ($action in 'timeout','wrong','lock') {
            $server=Start-Client $argsView
            try {
                Expect-Line 'Password:'
                $timer=[Diagnostics.Stopwatch]::StartNew()
                $expected=6
                if ($action -eq 'timeout') {
                    if (!$server.WaitForExit(125000) -or $timer.ElapsedMilliseconds -lt 119000) {
                        throw 'Password input deadline mismatch'
                    }
                } elseif ($action -eq 'wrong') {
                    $server.StandardInput.WriteLine('synthetic-wrong')
                    $expected=3
                } else {
                    $null=Check-Client 'lock sample.kdbx'
                    $expected=0
                }
                if (!$server.WaitForExit(5000) -or $server.ExitCode -ne $expected -or
                    $server.StandardOutput.ReadToEnd().Length -or $server.StandardError.ReadToEnd().Contains('Sharing')) {
                    throw "Automatic prompt $action failed"
                }
                "PASS automatic prompt $action after $($timer.ElapsedMilliseconds) ms, no sharing or output"
            } finally {Close-HostProcess}
        }
        if (!$AutoConsole) {return}
    }
    gcc -std=c11 -O2 -Wall -Wextra -Werror -static "$PSScriptRoot/windows_console.c" -o "$work/windows_console.exe"
    if ($LASTEXITCODE) {throw 'ConPTY build failed'}
    $oldLink=$env:LK_TEST_SHELL_LINK
    Push-Location $work.FullName
    try {
        $env:LK_TEST_SHELL_LINK=$shortcut.FullName
        ./windows_console.exe --auto
        if ($LASTEXITCODE) {throw 'Automatic shortcut console failed'}
        $null=Check-Client 'links-auto sample.kdbx Names Password Short --seconds 4'
        $timed=Get-ChildItem "$work/Short" -Recurse -Filter '*.lnk' | Select-Object -First 1
        $env:LK_TEST_SHELL_LINK=$timed.FullName
        ./windows_console.exe --auto-expire
        if ($LASTEXITCODE) {throw 'Configured shortcut console failed'}
    } finally {
        $env:LK_TEST_SHELL_LINK=$oldLink
        Pop-Location
        $null=Check-Client 'lock sample.kdbx'
    }
    return
}
if ($Peek -or $ExpiryProbe -or $DirectoryExpiry) {
    Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class PeekProbe {
    [DllImport("user32.dll",CharSet=CharSet.Unicode)]
    static extern IntPtr FindWindowEx(IntPtr parent,IntPtr after,string cls,string title);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr hwnd,out uint pid);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll")] static extern bool PostMessageW(IntPtr w,uint msg,IntPtr key,IntPtr arg);
    [DllImport("user32.dll")] static extern bool GetGUIThreadInfo(uint thread,ref Gui info);
    [StructLayout(LayoutKind.Sequential)]
    struct Gui {
        public int size,flags;
        public IntPtr active,focus,capture,menu,move,caret;
        public int left,top,right,bottom;
    }
    public static bool Modal(IntPtr w,string kind) {
        bool menu=kind=="menu";
        int command=menu ? 0xf100 : kind=="move" ? 0xf010 : 0xf000;
        uint pid,thread=GetWindowThreadProcessId(w,out pid);
        if (thread==0 || !PostMessageW(w,0x112,(IntPtr)command,(IntPtr)(menu ? 32 : 0))) return false;
        Gui info=new Gui { size=Marshal.SizeOf(typeof(Gui)) };
        for (int i=0;i<50;i++) {
            System.Threading.Thread.Sleep(20);
            if (!GetGUIThreadInfo(thread,ref info)) continue;
            if (menu ? info.menu==w && (info.flags&4)!=0 : info.move==w && (info.flags&2)!=0) return true;
        }
        return false;
    }
    public static bool Visible(uint pid) {
        IntPtr w=IntPtr.Zero;
        while ((w=FindWindowEx(IntPtr.Zero,w,"LazyKdbxPeek","lazykdbx"))!=IntPtr.Zero) {
            uint p;
            GetWindowThreadProcessId(w,out p);
            if (p==pid && IsWindowVisible(w)) return true;
        }
        return false;
    }
}
'@
    if ($ExpiryProbe -or $DirectoryExpiry) {
        $failed=0
        $vault='sample.kdbx'
        if ($DirectoryExpiry) {
            $vault='Store'
            $split=Start-Client 'split other.kdbx Store'
            try {
                $split.StandardInput.WriteLine('synthetic-密')
                $split.StandardInput.Close()
                if (!$split.WaitForExit(10000) -or $split.ExitCode) {throw 'Multi-block split failed'}
            } finally {$split.Dispose()}
            $refs=@(Get-ChildItem "$work/Store" -Recurse -Filter '*.lkref')
            if ($refs.Count -ne 2 -or @(Get-ChildItem "$work/Store/.lazykdbx/objects" -File).Count -lt 2) {
                throw 'Need multiple ciphertext objects and two references'
            }
        }
        foreach ($round in 1..6) {
            $server=Start-Client "share $vault 4"
            $windows=@()
            try {
                Authenticate
                $clock=[Diagnostics.Stopwatch]::StartNew()
                if (!$DirectoryExpiry -and $round -eq 1) {
                    $null=Check-Client 'index sample.kdbx Names'
                    $refs=@(Get-ChildItem "$work/Names" -Recurse -Filter '*.lkref')
                    if ($refs.Count -ne 2) {throw 'Need both synthetic entries'}
                }
                foreach ($i in 0..3) {
                    $proc=Start-Client ('peek '+$vault+' Password "'+$refs[$i%2].FullName+'"')
                    $windows+=$proc
                    $proc.StandardInput.Close()
                    while (![PeekProbe]::Visible($proc.Id)) {
                        if ($proc.HasExited -or $clock.ElapsedMilliseconds -gt 3000) {throw "Viewer startup failed round=$round index=$i exit=$($proc.ExitCode)"}
                        Start-Sleep -Milliseconds 10
                    }
                    Start-Sleep -Milliseconds (40+30*$i)
                }
                $pending=@($windows)
                while ($pending.Count -and $clock.ElapsedMilliseconds -lt 5500) {
                    $remaining=@()
                    foreach ($proc in $pending) {
                        if (!$proc.HasExited) {$remaining+=$proc;continue}
                        $ms=$clock.ElapsedMilliseconds
                        $visible=[PeekProbe]::Visible($proc.Id)
                        $bytes=$proc.StandardOutput.ReadToEnd().Length
                        "round=$round pid=$($proc.Id) exit=$($proc.ExitCode) elapsed=$ms visible=$visible stdout=$bytes"
                        if ($proc.ExitCode -ne 7 -or $visible -or $bytes -or $ms -lt 3700 -or $ms -gt 5000) {$failed++}
                    }
                    $pending=$remaining
                    if ($pending.Count) {Start-Sleep -Milliseconds 10}
                }
                foreach ($proc in $pending) {
                    "timeout round=$round pid=$($proc.Id) visible=$([PeekProbe]::Visible($proc.Id))"
                    $failed++
                }
                if (!$server.WaitForExit(1000) -or $server.ExitCode) {throw 'Host failed to expire'}
                if ($DirectoryExpiry) {Test-SourcePins Store $false}
            } finally {
                Close-HostProcess
                foreach ($proc in $windows) {
                    if (!$proc.HasExited) {$proc.Kill()}
                    $proc.Dispose()
                }
            }
        }
        if ($failed) {throw "$failed viewer expiry failures"}
        return
    }
    foreach ($action in 'move-replace','size-modify','menu-modify','move-lock','size-lock','move-expire','size-expire','menu-lock','menu-expire','expire','lock','kill','replace','modify') {
        $ttl=if ($action -like '*expire') {4} else {30}
        $server=Start-Client "share sample.kdbx $ttl"
        $viewer=$null
        try {
            Authenticate
            $timer=[Diagnostics.Stopwatch]::StartNew()
            $null=Check-Client "index sample.kdbx Names-$action"
            $ref=Get-ChildItem "$work/Names-$action" -Recurse -Filter '*.lkref' | Select-Object -First 1
            if (!$ref) {throw 'Missing reference'}
            $argsPeek='peek sample.kdbx Password "'+$ref.FullName+'"'
            $viewer=Start-Client $argsPeek
            $viewer.StandardInput.Close()
            while (![PeekProbe]::Visible($viewer.Id)) {
                if ($viewer.HasExited) {throw "Viewer exited $($viewer.ExitCode) $($viewer.StandardError.ReadToEnd())"}
                if ($timer.ElapsedMilliseconds -gt 3000) {throw 'No visible viewer'}
                Start-Sleep -Milliseconds 25
            }
            if (!(Check-Client 'list sample.kdbx')) {throw 'Host unavailable during peek'}
            if ($action.Contains('-') -and ![PeekProbe]::Modal($viewer.MainWindowHandle,$action.Split('-')[0])) {throw "Missing modal state for $action"}
            if ($action -like '*lock') {$null=Check-Client 'lock sample.kdbx'}
            if ($action -eq 'kill') {$server.Kill()}
            $code=7
            if ($action.Split('-')[-1] -in 'replace','modify') {
                $code=8
                $path=Join-Path $work.FullName 'sample.kdbx'
                if ($action -like '*replace') {
                    $other=Join-Path $work.FullName "replacement-$action.kdbx"
                    [IO.File]::Copy("$work/other.kdbx",$other)
                    [IO.File]::Move($other,$path,$true)
                } else {
                    [IO.File]::AppendAllText($path,'changed')
                }
            }
            if (!$viewer.WaitForExit(5000)) {throw "Viewer $action did not exit"}
            if ($viewer.ExitCode -ne $code -or $viewer.StandardOutput.ReadToEnd().Length -or [PeekProbe]::Visible($viewer.Id)) {
                throw "Viewer $action exit $($viewer.ExitCode), expected $code after $($timer.ElapsedMilliseconds) ms"
            }
            if ($action -like '*expire' -and ($timer.ElapsedMilliseconds -lt 3700 -or $timer.ElapsedMilliseconds -gt 5000)) {throw 'Deadline'}
            if (!$server.WaitForExit(3000)) {throw 'Host still running'}
            if ($code -eq 8) {Copy-Item "$source/AES.kdbx" $path -Force}
            $null=Check-Client $argsPeek 6
            "PASS peek $action, no stdout, no fallback"
        } finally {
            if ($viewer) {
                if (!$viewer.HasExited) {$viewer.Kill()}
                $viewer.Dispose()
            }
            Close-HostProcess
        }
    }
    foreach ($damage in 'object','manifest','metadata') {
        $dir="tree-$damage"
        $tree=Join-Path $work.FullName $dir
        $split=Start-Client "split sample.kdbx $dir"
        try {
            $split.StandardInput.WriteLine('synthetic-密')
            $split.StandardInput.Close()
            if (!$split.WaitForExit(5000) -or $split.ExitCode) {throw 'Split fixture'}
        } finally {$split.Dispose()}
        $ref=Get-ChildItem $tree -Recurse -Filter '*.lkref' | Select-Object -First 1
        if ($damage -eq 'object') {
            $uuid=[IO.File]::ReadAllText($ref.FullName).Substring(4,32)
            $server=Start-Client ('view '+$dir+' Password "'+$ref.FullName+'" '+$uuid+' 10')
            try {
                Expect-Line 'Password:'
                Test-SourcePins $dir $true
                $server.StandardInput.WriteLine('synthetic-密')
                Expect-Line Sharing
                $wait=[Diagnostics.Stopwatch]::StartNew()
                while (![PeekProbe]::Visible($server.Id)) {
                    if ($server.HasExited -or $wait.ElapsedMilliseconds -gt 3000) {throw 'Directory auto viewer missing'}
                    Start-Sleep -Milliseconds 25
                }
                $null=Check-Client "lock $dir"
                if (!$server.WaitForExit(4000) -or $server.ExitCode -or
                    $server.StandardOutput.ReadToEnd().Length) {throw 'Directory auto viewer lock'}
                Test-SourcePins $dir $false
                'PASS automatic directory viewer pins the snapshot during authentication and releases on lock'
            } finally {Close-HostProcess}
        }
        $head=Get-Content -LiteralPath "$tree/.lazykdbx/HEAD"
        $manifest="$tree/.lazykdbx/snapshots/$head"
        $parts=Get-Content -LiteralPath $manifest
        $path=if ($damage -eq 'object') {"$tree/.lazykdbx/objects/$($parts[2])"} else {$manifest}
        if (!(Test-Path -LiteralPath $path -PathType Leaf)) {throw 'Missing snapshot component'}
        $server=Start-Client "share $dir 30"
        $viewer=$null
        try {
            Authenticate
            $viewer=Start-Client ('peek '+$dir+' Password "'+$ref.FullName+'"')
            $viewer.StandardInput.Close()
            $timer=[Diagnostics.Stopwatch]::StartNew()
            while (![PeekProbe]::Visible($viewer.Id)) {
                if ($viewer.HasExited -or $timer.ElapsedMilliseconds -gt 3000) {throw 'Missing directory viewer'}
                Start-Sleep -Milliseconds 25
            }
            Start-Sleep -Milliseconds 300
            [IO.File]::WriteAllText("$tree/unrelated.txt",'public test')
            if ($viewer.WaitForExit(600)) {throw "Unrelated write closed viewer $($viewer.ExitCode) $($viewer.StandardError.ReadToEnd())"}
            if (!(Check-Client "list $dir")) {throw 'Host unavailable after unrelated write'}
            if ($damage -eq 'metadata') {
                [IO.Directory]::Move("$tree/.lazykdbx","$tree/former")
                Copy-Item -LiteralPath "$tree/former" -Destination "$tree/.lazykdbx" -Recurse
            } else {
                $bytes=[IO.File]::ReadAllBytes($path)
                $bytes[-1]=$bytes[-1] -bxor 1
                [IO.File]::WriteAllBytes($path,$bytes)
            }
            if (!$viewer.WaitForExit(3000) -or $viewer.ExitCode -ne 8 -or
                $viewer.StandardOutput.ReadToEnd().Length -or !$server.WaitForExit(3000) -or
                (Get-Content -LiteralPath "$tree/.lazykdbx/HEAD") -cne $head) {
                throw "Unchanged HEAD with damaged $damage"
            }
            "PASS directory peek ignores unrelated file, closes and stops sharing on damaged $damage"
        } finally {
            if ($viewer) {
                if (!$viewer.HasExited) {$viewer.Kill()}
                $viewer.Dispose()
            }
            Close-HostProcess
        }
    }
    $names=Join-Path $work.FullName 'Names-modify'
    $refs=@(Get-ChildItem $names -Recurse -Filter '*.lkref')
    if ($refs.Count -ne 2) {throw 'Missing twin entries'}
    $group=New-Item -ItemType Directory -Path "$names/另 一组"
    $null=New-Item -ItemType Directory -Path "$group/空目录"
    $firstPath=Join-Path $refs[0].DirectoryName '同 名.lkref'
    $secondPath=Join-Path $group.FullName '同 名.lkref'
    [IO.File]::Move($refs[0].FullName,$firstPath)
    [IO.File]::Move($refs[1].FullName,$secondPath)
    $collision=New-Item -ItemType Directory -Path "$group/同 名.LNK"
    try {
        foreach ($command in 'links','links-auto') {
            $null=Check-Client "$command sample.kdbx Names-modify Password Collision CollisionPlace" 1 -ExpectedError '^另 一组\\同 名\.lnk\r?\nInvalid shortcut input or conflicting output names\r?\n$'
            if ((Test-Path "$work/Collision") -or (Test-Path "$work/CollisionPlace")) {
                throw 'Partial Shell output on conflicting folder and shortcut names'
            }
        }
    } finally {
        [IO.Directory]::Delete($collision.FullName)
    }
    'PASS conflicting folder and shortcut rejected before creating either output'
    $null=Check-Client 'links sample.kdbx Names-modify Password bad Names-modify/location' 1
    $null=Check-Client 'links sample.kdbx Names-modify Password bad bad/location' 1
    $aliasRoot=Join-Path $work.FullName 'alias-root'
    $null=New-Item -ItemType Junction -Path $aliasRoot -Target $names
    try {
        $null=Check-Client 'links sample.kdbx Names-modify Password alias-root/bad' 1
        $null=Check-Client 'links sample.kdbx Names-modify Password bad alias-root/location' 1
        if ((Test-Path "$names/bad") -or (Test-Path "$names/location")) {throw 'Output in source'}
    } finally {
        [IO.Directory]::Delete($aliasRoot)
    }
    'PASS link tree and location reject junction back into references'
    $cmd='links sample.kdbx Names-modify Password "合成 入口" "位置 测试"'
    $null=Check-Client $cmd
    $links=Join-Path $work.FullName '合成 入口'
    $place=Join-Path $work.FullName '位置 测试'
    $container=New-Item -ItemType Directory -Path "$work/移动测试"
    $moved=Join-Path $container.FullName '新位置'
    [IO.Directory]::Move($place,$moved)
    $place=$moved
    $view=(New-Object -ComObject Shell.Application).NameSpace($place)
    $groups=@($view.Items() | ForEach-Object {$_.Path} | Sort-Object)
    $expectedGroups=@(Get-ChildItem -LiteralPath $links | ForEach-Object {$_.FullName} | Sort-Object)
    if (!$groups.Count -or (Compare-Object $groups $expectedGroups)) {throw 'Shell location did not resolve'}
    $null=Check-Client 'links sample.kdbx Names-modify Password bad "移动测试/新位置"' 1
    if (Test-Path -LiteralPath "$work/bad") {throw 'Invalid location created output'}
    'PASS Shell folder shortcut enumerates public groups without unlocking'
    $files=@(Get-ChildItem $links -Recurse -File)
    if ($files.Count -ne 2 -or ($files.Name -cne '同 名.lnk') -or
        !(Test-Path -LiteralPath "$links/另 一组/空目录" -PathType Container)) {throw 'Invalid links tree'}
    $null=Check-Client ('links sample.kdbx Names-modify Password "合成 入口"') 6
    $null=Check-Client 'links sample.kdbx Names-modify Password Names-modify/nested' 1
    $shell=New-Object -ComObject WScript.Shell
    foreach ($file in $files) {
        $link=$shell.CreateShortcut($file.FullName)
        $reference=[IO.Path]::ChangeExtension($file.FullName.Replace($links,$names),'.lkref')
        $id=[IO.File]::ReadAllText($reference).Substring(4,32)
        $expected='peek "'+(Join-Path $work.FullName 'sample.kdbx')+'" "Password" "'+$reference+'" '+$id
        if ($link.TargetPath -ine (Join-Path $work.FullName 'lazykdbx.exe') -or
            $link.Arguments -cne $expected) {throw 'Unexpected link target or arguments'}
        $null=Check-Client $link.Arguments 6
    }
    $saved=[IO.File]::ReadAllBytes($reference)
    try {
        $alternate=if ($reference -eq $firstPath) {$secondPath} else {$firstPath}
        [IO.File]::Copy($alternate,$reference,$true)
        $null=Check-Client $link.Arguments 1
    } finally {[IO.File]::WriteAllBytes($reference,$saved)}
    'PASS locked generation, duplicate leaves, empty group, no overwrite, stale UUID'
    $null=Check-Client 'links-auto sample.kdbx Names-modify Password Auto'
    $auto=$shell.CreateShortcut($file.FullName.Replace($links,"$work\Auto")).Arguments
    if ($auto -cne ('view'+$link.Arguments.Substring(4))) {throw 'Unexpected automatic link'}
    $null=Check-Client "$auto 0" 64
    foreach ($bad in '--seconds','--seconds 0','--seconds -1','--seconds 4s','--seconds 4294968','--seconds 99999999999') {
        $null=Check-Client "links-auto sample.kdbx Names-modify Password InvalidTime $bad" 64
    }
    if (Test-Path "$work/InvalidTime") {throw 'Bad duration created output'}
    $null=Check-Client 'links-auto sample.kdbx Names-modify Password Short ShortPlace --seconds 004'
    $null=Check-Client 'links-auto sample.kdbx Names-modify Password Long --seconds 60'
    foreach ($leaf in $files) {
        $base=$shell.CreateShortcut($leaf.FullName.Replace($links,"$work\Auto")).Arguments
        $short=$shell.CreateShortcut($leaf.FullName.Replace($links,"$work\Short")).Arguments
        $long=$shell.CreateShortcut($leaf.FullName.Replace($links,"$work\Long")).Arguments
        if ($short -cne "$base 4" -or $long -cne "$base 60") {throw 'Wrong generated duration'}
    }
    'PASS configured duration for every link, with and without Shell location, bad duration refused'
    foreach ($mode in 'changed','missing','expire','lock') {
        $server=Start-Client $short
        $viewer=$null
        try {
            Expect-Line 'Password:'
            $null=Check-Client $auto 6
            if ($mode -eq 'changed') {[IO.File]::Copy($alternate,$reference,$true)}
            if ($mode -eq 'missing') {[IO.File]::Delete($reference)}
            if ($mode -in 'changed','missing') {
                if (!$server.WaitForExit(4000) -or $server.ExitCode -ne 8 -or
                    $server.StandardError.ReadToEnd().Contains('Sharing')) {throw 'Stale automatic link'}
            } else {
                $server.StandardInput.WriteLine('synthetic-密')
                Expect-Line Sharing
                $timer=[Diagnostics.Stopwatch]::StartNew()
                Start-Sleep -Milliseconds 700
                $viewer=Start-Client $long
                $viewer.StandardInput.Close()
                while (![PeekProbe]::Visible($server.Id) -or ![PeekProbe]::Visible($viewer.Id)) {
                    if ($timer.ElapsedMilliseconds -gt 3000 -or $server.HasExited -or $viewer.HasExited) {
                        foreach ($proc in $server,$viewer) {
                            if ($proc.HasExited) {"exit $($proc.ExitCode) $($proc.StandardError.ReadToEnd())"}
                            else {"visible $([PeekProbe]::Visible($proc.Id))"}
                        }
                        throw 'Missing automatic viewer'
                    }
                    Start-Sleep -Milliseconds 25
                }
                if ($mode -eq 'lock') {$null=Check-Client 'lock sample.kdbx'}
                if (!$server.WaitForExit(4300) -or $server.ExitCode -ne 0 -or
                    !$viewer.WaitForExit(1000) -or $viewer.ExitCode -ne 7 -or
                    $viewer.StandardOutput.ReadToEnd().Length) {throw 'Automatic viewer did not lock'}
                if ($mode -eq 'expire' -and ($timer.ElapsedMilliseconds -lt 3500 -or
                    $timer.ElapsedMilliseconds -gt 4600)) {throw 'Unexpected automatic window'}
            }
            if ($server.StandardOutput.ReadToEnd().Length) {throw 'Unexpected host output'}
            "PASS automatic shortcut $mode and competing request denied"
        } finally {
            Close-HostProcess
            if ($viewer) {if (!$viewer.HasExited) {$viewer.Kill()};$viewer.Dispose()}
            [IO.File]::WriteAllBytes($reference,$saved)
        }
    }
    foreach ($suffix in '',' 1') {
        $server=Start-Client 'watch sample.kdbx 30'
        $client=$null
        try {
            Expect-Line Waiting
            $client=Start-Client ('open sample.kdbx "'+$reference+'" Password'+$suffix)
            $client.StandardInput.Close()
            Expect-Line 'Password:'
            [IO.File]::Copy($alternate,$reference,$true)
            if (!$client.WaitForExit(4000) -or $client.ExitCode -ne 8 -or
                $client.StandardOutput.ReadToEnd().Length -or !$server.WaitForExit(4000) -or
                $server.StandardError.ReadToEnd().Contains('Sharing')) {throw 'CLI stale reference'}
        } finally {
            Close-HostProcess
            if ($client) {$client.Dispose()}
            [IO.File]::WriteAllBytes($reference,$saved)
        }
    }
    'PASS watch open current and history cancel changed UUID without password input'
    foreach ($phase in 'prompt','visible') {
        $server=Start-Client 'watch sample.kdbx 30'
        $first=$null
        $second=$null
        try {
            Expect-Line Waiting
            $start=[Diagnostics.ProcessStartInfo]::new($file.FullName)
            $start.UseShellExecute=$true
            $first=[Diagnostics.Process]::Start($start)
            Expect-Line 'Password:'
            $start.FileName=$files[0].FullName
            $second=[Diagnostics.Process]::Start($start)
            if (!$second.WaitForExit(3000) -or $second.ExitCode -ne 6 -or
                [PeekProbe]::Visible($first.Id) -or $first.HasExited) {throw 'Competing shortcut admitted'}
            if ($phase -eq 'visible') {
                $server.StandardInput.WriteLine('synthetic-密')
                Expect-Line Sharing
                $timer=[Diagnostics.Stopwatch]::StartNew()
                while (![PeekProbe]::Visible($first.Id)) {
                    if ($first.HasExited -or $timer.ElapsedMilliseconds -gt 3000) {throw 'Viewer missing'}
                    Start-Sleep -Milliseconds 25
                }
            }
            [IO.File]::Copy($alternate,$reference,$true)
            if (!$first.WaitForExit(3000) -or $first.ExitCode -ne 8 -or
                !$server.WaitForExit(3000)) {throw "Stale shortcut during $phase"}
            "PASS competing shortcut denied, reference changed during $phase stops sharing"
        } finally {
            Close-HostProcess
            foreach ($client in $first,$second) {if ($client) {$client.Dispose()}}
            [IO.File]::WriteAllBytes($reference,$saved)
        }
    }
    $server=Start-Client 'watch sample.kdbx 4'
    $windows=@()
    try {
        Expect-Line Waiting
        foreach ($i in 1,2) {
            $start=[Diagnostics.ProcessStartInfo]::new($files[$i-1].FullName)
            $start.UseShellExecute=$true
            $child=[Diagnostics.Process]::Start($start)
            if (!$child) {throw 'Shell did not return a process'}
            $windows+=$child
            if ($i -eq 1) {
                Authenticate
                $timer=[Diagnostics.Stopwatch]::StartNew()
            }
            while (![PeekProbe]::Visible($child.Id)) {
                if ($child.HasExited -or $timer.ElapsedMilliseconds -gt 3300) {throw 'Shortcut window missing'}
                Start-Sleep -Milliseconds 25
            }
            if ($i -eq 1) {Start-Sleep -Milliseconds 1500}
        }
        if (![PeekProbe]::Modal($child.MainWindowHandle,'menu')) {throw 'Second viewer menu missing'}
        Expect-Line Locked
        Expect-Line Waiting
        if ($timer.ElapsedMilliseconds -lt 3700 -or $timer.ElapsedMilliseconds -gt 5000) {throw 'Shared deadline'}
        $fresh=[Diagnostics.Process]::Start($start)
        if (!$fresh) {throw 'No new shortcut process'}
        try {
            Authenticate
            foreach ($child in $windows) {
                if (!$child.WaitForExit(1000) -or $child.ExitCode -ne 7) {throw 'Old viewer survived reauthentication'}
            }
            $timer.Restart()
            while (![PeekProbe]::Visible($fresh.Id)) {
                if ($fresh.HasExited -or $timer.ElapsedMilliseconds -gt 2500) {throw 'Fresh viewer missing'}
                Start-Sleep -Milliseconds 25
            }
        } finally {$windows+=$fresh}
        $null=Check-Client 'lock sample.kdbx'
        if (!$fresh.WaitForExit(2000) -or $fresh.ExitCode -ne 7) {throw 'Fresh viewer lock'}
        'PASS watch expires both Shell viewers including active menu, fresh authentication opens only new viewer'
    } finally {
        Close-HostProcess
        foreach ($child in $windows) {$child.Dispose()}
        foreach ($file in $files) {[IO.File]::Delete($file.FullName)}
    }
    return
}
$server=Start-Client 'share sample.kdbx'
try {
    Expect-Line 'Password:'
    $server.StandardInput.WriteLine('wrong-test-password')
    Expect-Line Locked
    Expect-Line 'Authentication failed'
    if (!$server.WaitForExit(5000) -or $server.ExitCode -ne 3 -or $server.StandardOutput.ReadToEnd().Length) {
        throw 'wrong password did not fail closed'
    }
    $null=Check-Client 'list sample.kdbx' 6
    'PASS wrong password did not create a shared window'
} finally {Close-HostProcess}
$seconds=if ($Realtime) {900} else {4}
$server=Start-Client $(if ($Realtime) {'share sample.kdbx'} else {'share sample.kdbx 4'})
try {
    Expect-Line 'Password:'
    $null=Check-Client 'list sample.kdbx' 6
    $server.StandardInput.WriteLine('synthetic-密')
    Expect-Line Sharing
    $watch=[Diagnostics.Stopwatch]::StartNew()
    if ((Check-Client 'tree sample.kdbx') -notmatch '^G[0-9a-f]{32}\t') {throw 'shared tree'}
    $rows=(Check-Client 'list sample.kdbx').TrimEnd().Split([char]10)
    if ($rows.Count -ne 2) {throw 'list'}
    $one=$rows[0].Substring(0,32)
    $two=$rows[1].Substring(0,32)
    if ($Fzf) {
        $one=& "$PSScriptRoot/select_fixture.ps1" -Rows $rows -Index 0
        'PASS fzf received only the list and selected a UUID'
    }
    if ((Check-Client "get sample.kdbx $one Password") -cne 'current-1-密') {throw 'first'}
    if ((Check-Client "get sample.kdbx $one Password 1") -cne 'previous') {throw 'shared previous'}
    $null=Check-Client "get sample.kdbx $one Password 2" 5
    if ((Check-Client "history sample.kdbx $one") -notmatch "^1\s") {throw "shared history"}
    if ((Check-Client "get sample.kdbx $one Long") -cne ('y'*100003)) {throw 'large field'}
    $null=Check-Client 'list other.kdbx' 6
    $null=Check-Client "get sample.kdbx $one missing" 5
    $null=Check-Client 'share sample.kdbx' 6
    "PASS list/get across processes, busy prompt, vault separation and duplicate host"
    Start-Sleep -Milliseconds ($seconds*600-$watch.ElapsedMilliseconds)
    if ((Check-Client "get sample.kdbx $two Password") -cne 'current-2-密') {throw 'second'}
    if (!$server.WaitForExit($seconds*1000+1500-$watch.ElapsedMilliseconds)) {throw 'renewed'}
    if ($watch.ElapsedMilliseconds -lt ($seconds*1000-200) -or $server.ExitCode) {throw 'early expiry'}
    Expect-Line Locked
    $null=Check-Client 'list sample.kdbx' 6
    "PASS fixed expiry $($watch.ElapsedMilliseconds) ms"
} finally {Close-HostProcess}

function Expect-Stop {
    Expect-Line Locked
    if (!$server.WaitForExit(5000) -or $server.ExitCode -or $server.StandardOutput.ReadToEnd().Length) {
        throw 'Host failed to lock cleanly'
    }
    $null=Check-Client 'list sample.kdbx' 6
}
$null='synthetic-密' | & "$work/lazykdbx.exe" split "$work/sample.kdbx" "$work/Store"
if ($LASTEXITCODE) {throw 'split for shared access'}
$server=Start-Client $(if ($WatchRealtime) {'watch Store'} else {'watch Store 2'})
$first=$null
try {
    Expect-Line Waiting
    $ref=Get-ChildItem "$work/Store" -Recurse -File | Where-Object Name -Match $two
    if ((Get-Content -LiteralPath $ref.FullName -Raw) -notmatch "^LK1 $two") {throw 'locked reference'}
    if ($Fzf) {
        $public=(Check-Client 'refs Store').TrimEnd().Split([char]10)
        if ($public.Count -ne 2 -or ($public -join '') -match 'current-|previous|\.lazykdbx') {throw 'locked listing'}
        $index=[array]::IndexOf($public.Substring(0,32),$two)
        if ($index -lt 0) {throw 'public UUID'}
        $selected=& "$PSScriptRoot/select_fixture.ps1" -Rows $public -Index $index
        if ($selected -cne $two) {throw 'locked selection'}
        $ref=Get-Item -LiteralPath (Join-Path "$work/Store" $public[$index].Substring(33))
        'PASS watch remains locked while refs and fzf select a duplicate'
    }
    Start-Sleep -Milliseconds 2200
    if ($server.HasExited) {throw 'window began before authentication'}
    $first=Start-Client ('open Store "'+$ref.FullName+'" Password')
    $first.StandardInput.Close()
    Expect-Line 'Password:'
    $null=Check-Client "get Store $one Password" 6
    $null=Check-Client 'list Store' 6
    if ($first.HasExited) {throw 'first reader did not wait'}
    $server.StandardInput.WriteLine('synthetic-密')
    Expect-Line Sharing
    if (!$first.WaitForExit(4000) -or $first.ExitCode -or $first.StandardOutput.ReadToEnd() -cne 'current-2-密') {
        throw 'first reader failed'
    }
    if ((Check-Client "get Store $one Password") -cne 'current-1-密') {throw 'post-auth reader failed'}
    $elapsed=[Diagnostics.Stopwatch]::StartNew()
    if ($WatchRealtime) {
        Start-Sleep -Seconds 540
        if ((Check-Client "get Store $one Password") -cne 'current-1-密') {throw 'watch minute 9'}
        'PASS watch minute 9 independent read'
        Start-Sleep -Milliseconds (897000-$elapsed.ElapsedMilliseconds)
        if ((Check-Client "get Store $two Password") -cne 'current-2-密') {throw 'watch second 897'}
        'PASS watch second 897 independent read'
    }
    Expect-Line Locked
    if ($WatchRealtime) {
        if ($elapsed.ElapsedMilliseconds -lt 899500 -or $elapsed.ElapsedMilliseconds -gt 902000) {throw 'watch real expiry'}
        "PASS watch real fixed expiry $($elapsed.ElapsedMilliseconds) ms from initial post-auth read"
    }
    Expect-Line Waiting
    $first.Dispose()
    $first=Start-Client "get Store $one Password"
    $first.StandardInput.Close()
    Expect-Line 'Password:'
    if ($first.HasExited) {throw 'new window did not prompt'}
    $server.StandardInput.WriteLine('synthetic-密')
    Expect-Line Sharing
    if (!$first.WaitForExit(4000) -or $first.ExitCode -or $first.StandardOutput.ReadToEnd() -cne 'current-1-密') {
        throw 'second window failed'
    }
    $null=Check-Client 'lock Store'
    Expect-Stop
    'PASS watch: first pending read only, expiry, fresh authentication and manual stop'
} finally {
    if ($first) {if (!$first.HasExited) {$first.Kill()};$first.Dispose()}
    Close-HostProcess
}
Copy-Item "$work/sample.kdbx" "$work/pinned.kdbx"
$server=Start-Client 'watch pinned.kdbx'
try {
    Expect-Line Waiting
    Move-Item "$work/pinned.kdbx" "$work/previous.kdbx"
    Copy-Item "$work/previous.kdbx" "$work/pinned.kdbx"
    $null=Check-Client 'list pinned.kdbx' 6
    Expect-Line Locked
    if (!$server.WaitForExit(4000) -or $server.ExitCode -ne 8) {throw 'watch replaced vault'}
    'PASS watch refuses byte-identical replacement before prompting'
} finally {Close-HostProcess}
foreach ($mode in 'abandon','lock','wrong') {
    $server=Start-Client 'watch sample.kdbx'
    $first=$null
    try {
        Expect-Line Waiting
        $first=Start-Client "get sample.kdbx $one Password"
        $first.StandardInput.Close()
        Expect-Line 'Password:'
        switch ($mode) {
            abandon {$first.Kill()}
            lock {$null=Check-Client 'lock sample.kdbx'}
            wrong {$server.StandardInput.WriteLine('synthetic-wrong')}
        }
        Expect-Line Locked
        if (!$server.WaitForExit(4000) -or !$first.WaitForExit(4000) -or
            !$first.ExitCode -or $first.StandardOutput.ReadToEnd().Length) {throw "watch $mode data"}
        $null=Check-Client 'list sample.kdbx' 6
        "PASS watch $mode - no output or shared window"
    } finally {
        if ($first) {if (!$first.HasExited) {$first.Kill()};$first.Dispose()}
        Close-HostProcess
    }
}
$server=Start-Client 'watch Store'
$pending=$null
try {
    Expect-Line Waiting
    $pending=Start-Client "get Store $one Password"
    $pending.StandardInput.Close()
    Expect-Line 'Password:'
    Test-SourcePins Store $true
    $server.StandardInput.WriteLine('synthetic-密')
    Expect-Line Sharing
    if (!$pending.WaitForExit(5000) -or $pending.ExitCode -or
        $pending.StandardOutput.ReadToEnd() -cne 'current-1-密') {throw 'Directory prompt delivery'}
    Test-SourcePins Store $false
    $null=Check-Client 'lock Store'
    Expect-Stop
    'PASS directory watch pins manifest and objects during prompt, releases after delivery'
} finally {
    if ($pending) {if (!$pending.HasExited) {$pending.Kill()};$pending.Dispose()}
    Close-HostProcess
}
$server=Start-Client 'share Store'
try {
    Authenticate
    $ref=Get-ChildItem "$work/Store" -Recurse -File | Where-Object Name -Match $two
    $value=Check-Client ('open Store "'+$ref.FullName+'" Password')
    if ($value -cne 'current-2-密') {throw 'shared directory'}
    if ((Check-Client ('open Store "'+$ref.FullName+'" Password 1')) -cne 'previous') {throw 'directory history'}
    $null=Check-Client 'list sample.kdbx' 6
    $null=Check-Client 'lock Store'
    Expect-Stop
    'PASS encrypted directory share and reference without unlocking source file'
} finally {Close-HostProcess}
$server=Start-Client 'share sample.kdbx'
try {
    Expect-Line 'Password:'
    $null=Check-Client 'lock sample.kdbx'
    Expect-Stop
    'PASS lock while authentication pending cancels password input without a reply'
} finally {Close-HostProcess}
$server=Start-Client 'share sample.kdbx'
try {
    Authenticate
    $null=Check-Client 'index sample.kdbx Names'
    $ref=Get-ChildItem "$work/Names" -Recurse -File | Where-Object Name -Match $one
    if ((Check-Client ('open sample.kdbx "'+$ref.FullName+'" Password')) -cne 'current-1-密') {
        throw 'shared reference did not resolve'
    }
    'PASS index and open via separate clients'
    Copy-Item "$work/lazykdbx.exe" "$work/other.exe"
    $null=Check-Client 'list sample.kdbx' 6 'other.exe'
    if ((Check-Client "get .\SAMPLE.kdbx $one Password") -cne 'current-1-密') {throw 'path'}
    $batch=@()
    try {
        foreach ($i in 0..11) {
            $id=if ($i%2) {$two} else {$one}
            $client=Start-Client "get sample.kdbx $id Password"
            $client.StandardInput.Close()
            $batch+=$client
        }
        for ($i=0;$i -lt $batch.Count;$i++) {
            $expected=if ($i%2) {'current-2-密'} else {'current-1-密'}
            $client=$batch[$i]
            if (!$client.WaitForExit(12000) -or $client.ExitCode -or
                $client.StandardOutput.ReadToEnd() -cne $expected) {throw "concurrent client $i"}
        }
        'PASS 12 independent simultaneous clients, correct field per UUID'
    } finally {
        foreach ($client in $batch) {
            if (!$client.HasExited) {$client.Kill()}
            $client.Dispose()
        }
    }
    $null=Check-Client 'lock sample.kdbx'
    Expect-Stop
    'PASS different executable path denied and cross-process lock'
} finally {Close-HostProcess}
$server=Start-Client 'share sample.kdbx'
try {
    Authenticate
    $server.Kill()
    if (!$server.WaitForExit(5000)) {throw 'test host did not exit'}
    $null=Check-Client 'list sample.kdbx' 6
    'PASS host death prevents reuse'
} finally {Close-HostProcess}
# Read a single byte, then stop draining stdout until after revocation.
foreach ($reason in 'lock','death','expiry','watch','reference') {
    $server=Start-Client $(if ($reason -eq 'watch') {'watch sample.kdbx 2'} elseif ($reason -eq 'expiry') {'share sample.kdbx 2'} else {'share sample.kdbx'})
    $slow=$null
    try {
        if ($reason -eq 'watch') { Expect-Line Waiting } else { Authenticate }
        if ($reason -eq 'reference') {
            $slowRef=Join-Path $work.FullName 'slow.lkref'
            [IO.File]::WriteAllText($slowRef,"LK1 $one"+[char]10)
            $slow=Start-Client 'open sample.kdbx slow.lkref Long'
        } else {$slow=Start-Client "get sample.kdbx $one Long"}
        if ($reason -eq 'watch') { Authenticate }
        $slow.StandardInput.Close()
        $head=[byte[]]::new(1)
        $read=$slow.StandardOutput.BaseStream.ReadAsync($head,0,1)
        if (!$read.Wait(3000) -or $read.Result -ne 1 -or $head[0] -ne 121 -or $slow.HasExited) {
            throw "no blocked writer for $reason"
        }
        if ($reason -eq 'lock') { $null=Check-Client 'lock sample.kdbx' }
        if ($reason -eq 'death') { $server.Kill() }
        if ($reason -eq 'reference') {
            $swapRef=Join-Path $work.FullName 'swap.lkref'
            [IO.File]::WriteAllText($swapRef,"LK1 $two"+[char]10)
            [IO.File]::Move($swapRef,$slowRef,$true)
        }
        if ($reason -eq 'watch') {
            Expect-Line Locked
            Expect-Line Waiting
            if ($server.HasExited) {throw 'watch unexpectedly stopped'}
        } elseif (!$server.WaitForExit(5000)) {throw 'host did not stop'}
        if (!$slow.WaitForExit(2000)) {throw "stdout blocked after $reason"}
        $tail=$slow.StandardOutput.ReadToEnd()
        if ($slow.ExitCode -ne 7 -or $tail.Length -ge 100002 -or $tail -match '[^y]') {
            throw "unexpected output after $reason, exit $($slow.ExitCode) length $($tail.Length)"
        }
        if ($reason -eq 'watch') {
            $null=Check-Client 'lock sample.kdbx'
            Expect-Stop
        }
        "PASS blocked stdout cancelled on $reason, $($tail.Length+1) bytes already delivered"
    } finally {
        if ($slow) {if (!$slow.HasExited) {$slow.Kill()};$slow.Dispose()}
        Close-HostProcess
    }
}

foreach ($vault in 'Store','sample.kdbx') {
    $component=if ($vault -eq 'Store') {"$work/Store/.lazykdbx/HEAD"} else {"$work/sample.kdbx"}
    $server=Start-Client "share $vault"
    try {
        Authenticate
        [IO.File]::Move($component,"$work/held-aside")
        try { $null=Check-Client "list $vault" 6 }
        finally { [IO.File]::Move("$work/held-aside",$component) }
        Expect-Stop
        $null=Check-Client "list $vault" 6
        "PASS missing source invalidates $vault even after same file returns"
    } finally {Close-HostProcess}
}

foreach ($vault in 'sample.kdbx','Store') {
    $path=if ($vault -eq 'Store') {"$work/Store/.lazykdbx/HEAD"} else {"$work/sample.kdbx"}
    foreach ($change in 'rename-back','rewrite-back') {
        $server=Start-Client "share $vault"
        try {
            Authenticate
            $original=[IO.File]::ReadAllBytes($path)
            $time=[IO.File]::GetLastWriteTimeUtc($path)
            Start-Sleep -Milliseconds 40
            if ($change -eq 'rename-back') {
                [IO.File]::Move($path,"$work/temporary-location")
                [IO.File]::Move("$work/temporary-location",$path)
            } else {
                [IO.File]::WriteAllBytes($path,[byte[]]@(1,2,3))
                [IO.File]::WriteAllBytes($path,$original)
                [IO.File]::SetLastWriteTimeUtc($path,$time)
            }
            if ([IO.File]::GetLastWriteTimeUtc($path) -ne $time) {throw 'last write time changed'}
            $null=Check-Client "list $vault" 8
            Expect-Stop
            "PASS $vault $change invalidates sharing despite restored content and write time"
        } finally {Close-HostProcess}
    }
}
$server=Start-Client 'share Store'
try {
    Authenticate
    [void][IO.Directory]::CreateDirectory("$work/Store/Offline")
    if ((Check-Client "get Store $one Password") -cne 'current-1-密') {throw 'offline directory disrupted sharing'}
    $null=Check-Client 'lock Store'
    Expect-Stop
    'PASS offline name-tree edits do not invalidate the selected version'
} finally {Close-HostProcess}

foreach ($edit in 'replace','rewrite') {
    $server=Start-Client 'share sample.kdbx'
    try {
        Authenticate
        if ($edit -eq 'replace') {
            Copy-Item "$source/AES.kdbx" "$work/identical.kdbx"
            [IO.File]::Move("$work/identical.kdbx","$work/sample.kdbx",$true)
        } else {
            [IO.File]::WriteAllBytes("$work/sample.kdbx",[IO.File]::ReadAllBytes("$work/other.kdbx"))
        }
        $null=Check-Client 'list sample.kdbx' 8
        Expect-Stop
        "PASS $edit detected across processes"
    } finally {Close-HostProcess}
}

cmake --build "$PSScriptRoot/../build/cli" --target share_pause
if ($LASTEXITCODE) {throw 'Could not build delayed-output test'}
Copy-Item "$PSScriptRoot/../build/cli/share_pause.exe" $work
foreach ($stage in 'INFLATE','XML','INITIAL','REUSE','EXPIRY') {
    $timed=$stage -eq 'EXPIRY'
    $mode=if ($timed) {'REUSE'} else {$stage}
    $duration=if ($timed) {2} else {30}
    $server=Start-Client "share Store $duration" 'share_pause.exe' -Decode $mode
    $reader=$null
    try {
        if ($stage -in 'INFLATE','XML','INITIAL') {
            Expect-Line 'Password:'
            $server.StandardInput.WriteLine('synthetic-密')
        } else {
            Authenticate
            $reader=Start-Client 'list Store' 'share_pause.exe'
            $reader.StandardInput.Close()
        }
        if ($stage -in 'INFLATE','XML') {Expect-Line "$stage 65536"}
        else {Expect-Line 'Before verification'}
        if ($timed) {Start-Sleep -Milliseconds 2200}
        else {$null=Check-Client 'lock Store' 0 'share_pause.exe'}
        $server.StandardInput.WriteLine('!')
        $server.StandardInput.Close()
        if (!$server.WaitForExit(5000) -or $server.StandardOutput.ReadToEnd().Length -or
            $server.StandardError.ReadToEnd().Trim() -cne 'Locked') {throw "Continued decode $stage"}
        if ($reader -and (!$reader.WaitForExit(5000) -or !$reader.ExitCode -or $reader.StandardOutput.ReadToEnd().Length)) {
            throw "Delivered revoked result $stage"
        }
        Test-SourcePins Store $false
        if ($stage -in 'INFLATE','XML') {"PASS $stage stopped after 64 KiB on lock"}
        else {"PASS $stage revoked before payload decryption"}
    } finally {
        if ($reader) {if (!$reader.HasExited) {$reader.Kill()};$reader.Dispose()}
        Close-HostProcess
    }
}
foreach ($verb in 'share','watch') {
    $server=Start-Client "$verb Store" 'share_pause.exe' -PauseBlock
    try {
        Expect-Line 'First block'
        $null=Check-Client 'lock Store' 0 'share_pause.exe'
        $server.StandardInput.WriteLine('!')
        $server.StandardInput.Close()
        if (!$server.WaitForExit(4000) -or $server.ExitCode -or $server.StandardOutput.ReadToEnd().Length -or
            $server.StandardError.ReadToEnd().Trim() -cne 'Locked') {throw "Continued $verb after lock"}
        Test-SourcePins Store $false
        "PASS lock interrupts $verb startup before a prompt or second block"
    } finally {Close-HostProcess}
}
foreach ($action in 'lock','death','expiry') {
    $server=Start-Client 'share Store 3' 'share_pause.exe'
    $paused=$null
    try {
        Authenticate
        $paused=Start-Client 'list Store' 'share_pause.exe' -PauseBlock
        $ready=$paused.StandardError.ReadLineAsync()
        if (!$ready.Wait(4000) -or $ready.Result -cne 'First block') {throw "No block pause for $action"}
        if ($action -eq 'lock') {$null=Check-Client 'lock Store' 0 'share_pause.exe'}
        if ($action -eq 'death') {$server.Kill()}
        if (!$server.WaitForExit(5000)) {throw "Host failed to stop on $action"}
        $paused.StandardInput.WriteLine('!')
        if (!$paused.WaitForExit(4000) -or $paused.ExitCode -ne 7 -or
            $paused.StandardOutput.ReadToEnd().Length -or $paused.StandardError.ReadToEnd().Contains('Extra block')) {
            throw "Verification continued after $action"
        }
        Test-SourcePins Store $false
        "PASS $action interrupts client verification after first ciphertext block"
    } finally {
        if ($paused) {if (!$paused.HasExited) {$paused.Kill()};$paused.Dispose()}
        Close-HostProcess
    }
}
Copy-Item "$source/AES.kdbx" "$work/sample.kdbx" -Force
# The directory handle alone does not keep its selected version stable.
$headFile="$work/Store/.lazykdbx/HEAD"
$headBytes=[IO.File]::ReadAllBytes($headFile)
$server=Start-Client 'watch Store'
try {
    Expect-Line Waiting
    [IO.File]::Copy($headFile,"$work/watch-head")
    [IO.File]::Move("$work/watch-head",$headFile,$true)
    $null=Check-Client 'list Store' 6
    Expect-Line Locked
    if (!$server.WaitForExit(4000) -or $server.ExitCode -ne 8) {throw 'watch replaced HEAD'}
    'PASS watch rejects same-content HEAD replacement before prompting'
} finally {Close-HostProcess}
$server=Start-Client 'share Store' 'share_pause.exe'
$paused=$null
try {
    Authenticate
    $paused=Start-Client "get Store $one Password" 'share_pause.exe'
    $ready=$paused.StandardError.ReadLineAsync()
    if (!$ready.Wait(5000) -or $ready.Result -cne 'Pending') {throw 'no directory read'}
    Test-SourcePins Store $true
    try {
        [IO.File]::WriteAllBytes($headFile,$headBytes)
        throw 'HEAD writable during output'
    } catch [IO.IOException] {
        if (($_.Exception.HResult -band 65535) -ne 32) {throw}
    }
    $paused.StandardInput.WriteLine('!')
    if (!$paused.WaitForExit(5000) -or $paused.ExitCode -or $paused.StandardOutput.ReadToEnd() -cne 'current-1-密') {
        throw 'pinned directory output'
    }
    [IO.File]::WriteAllBytes("$work/next-head",$headBytes)
    [IO.File]::Move("$work/next-head",$headFile,$true)
    $null=Check-Client 'list Store' 8 'share_pause.exe'
    Expect-Stop
    'PASS HEAD, manifest and objects pinned through client output, HEAD replacement invalidates window'
} finally {
    if ($paused) {if (!$paused.HasExited) {$paused.Kill()};$paused.Dispose()}
    Close-HostProcess
}

foreach ($action in 'lock','death','expiry') {
    $server=Start-Client $(if ($action -eq 'expiry') {'share sample.kdbx 2'} else {'share sample.kdbx'}) 'share_pause.exe'
    $paused=$null
    try {
        Authenticate
        $paused=Start-Client "get sample.kdbx $one Password" 'share_pause.exe'
        $ready=$paused.StandardError.ReadLineAsync()
        if (!$ready.Wait(5000) -or $ready.Result -cne 'Pending') {throw 'not paused before output'}
        if ($action -eq 'lock') { $null=Check-Client 'lock sample.kdbx' 0 'share_pause.exe' }
        if ($action -eq 'death') { $server.Kill() }
        if (!$server.WaitForExit(5000)) { throw 'host did not stop' }
        $paused.StandardInput.WriteLine('!')
        if (!$paused.WaitForExit(5000) -or $paused.ExitCode -ne 7 -or $paused.StandardOutput.ReadToEnd().Length) {
            throw "delayed output was not revoked after $action"
        }
        "PASS $action between receiving a field and submitting stdout"
    } finally {
        if ($null -ne $paused) {
            if (!$paused.HasExited) {$paused.Kill()}
            $paused.Dispose()
        }
        Close-HostProcess
    }
}

$server=Start-Client 'watch sample.kdbx 3' 'share_pause.exe'
$first=$late=$null
try {
    Expect-Line Waiting
    $first=Start-Client 'list sample.kdbx' 'share_pause.exe'
    Expect-Line 'Password:'
    $late=Start-Client 'list sample.kdbx' 'share_pause.exe' -DelaySource
    $ready=$late.StandardError.ReadLineAsync()
    if (!$ready.Wait(5000) -or $ready.Result -cne 'Before connect') {throw 'no delayed connection'}
    $server.StandardInput.WriteLine('synthetic-密')
    Expect-Line Sharing
    if (!$first.WaitForExit(5000) -or $first.ExitCode -or !$first.StandardOutput.ReadToEnd().Length) {throw 'first rejected'}
    $late.StandardInput.WriteLine('!')
    if (!$late.WaitForExit(5000) -or $late.ExitCode -ne 6 -or $late.StandardOutput.ReadToEnd().Length) {
        throw 'request crossed the unlock boundary'
    }
    $null=Check-Client 'list sample.kdbx' 0 'share_pause.exe'
    $late.Dispose()
    $late=Start-Client 'list sample.kdbx' 'share_pause.exe' -DelaySource
    $ready=$late.StandardError.ReadLineAsync()
    if (!$ready.Wait(5000) -or $ready.Result -cne 'Before connect') {throw 'no old request'}
    Expect-Line Locked
    Expect-Line Waiting
    $late.StandardInput.WriteLine('!')
    if (!$late.WaitForExit(5000) -or $late.ExitCode -ne 6 -or $late.StandardOutput.ReadToEnd().Length) {
        throw 'old request crossed expiry'
    }
    Expect-Line Waiting
    $first.Dispose()
    $first=Start-Client 'list sample.kdbx' 'share_pause.exe'
    Expect-Line 'Password:'
    $server.StandardInput.WriteLine('synthetic-密')
    Expect-Line Sharing
    if (!$first.WaitForExit(5000) -or $first.ExitCode -or !$first.StandardOutput.ReadToEnd().Length) {throw 'new prompt failed'}
    'PASS stale request after expiry rejected, host remains available for fresh authentication'
    $null=Check-Client 'lock sample.kdbx' 0 'share_pause.exe'
    Expect-Stop
    'PASS delayed request started during authentication cannot join the next window'
} finally {
    foreach ($client in $first,$late) {
        if ($client) {if (!$client.HasExited) {$client.Kill()};$client.Dispose()}
    }
    Close-HostProcess
}
