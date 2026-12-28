param([ValidateSet('fzf','broot')][string[]]$Tools=@('fzf','broot'))
$ErrorActionPreference='Stop'
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {throw 'Use standard token'}
$source=Get-ChildItem "$PSScriptRoot/../build" -Directory | Where-Object {
    $_.Name -match '^[a-f0-9]{32}$' -and (Test-Path "$_/AES.kdbx") -and (Test-Path "$_/ID.kdbx")
} | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (!$source) {throw 'Run reader.ps1'}
$work=New-Item -ItemType Directory "$PSScriptRoot/../build/$([guid]::NewGuid().ToString('N'))"
Copy-Item "$PSScriptRoot/../build/cli/lazykdbx.exe","$PSScriptRoot/pick.ps1" $work
gcc -std=c11 -O2 -Wall -Wextra -Werror -static "$PSScriptRoot/windows_console.c" -o "$work/console.exe"
if ($LASTEXITCODE) {throw 'ConPTY build'}
Push-Location $work
try {
    '{}' | Set-Content minimal.hjson
    $rows='synthetic-密' | ./lazykdbx.exe list "$source/AES.kdbx"
    if ($LASTEXITCODE -or $rows.Count -ne 2) {throw 'fixture'}
    $null='synthetic-密' | ./lazykdbx.exe split "$source/AES.kdbx" Store
    if ($LASTEXITCODE) {throw 'split'}
    foreach ($tool in $Tools) {
        $info=[Diagnostics.ProcessStartInfo]::new("$work/console.exe","--$tool")
        $info.UseShellExecute=$false
        $info.WorkingDirectory=$work.FullName
        foreach ($name in 'XDG_CONFIG_HOME','XDG_DATA_HOME','XDG_CACHE_HOME','HOME','USERPROFILE','APPDATA','LOCALAPPDATA') {
            $info.Environment[$name]=$work.FullName
        }
        foreach ($name in 'FZF_DEFAULT_OPTS','FZF_DEFAULT_OPTS_FILE','FZF_DEFAULT_COMMAND','BROOT_CONFIG_DIR') {
            [void]$info.Environment.Remove($name)
        }
        $info.Environment['LK_TEST_SHELL']=(Get-Command pwsh.exe).Source
        $info.Environment['LK_TEST_ID']=$rows[1].Substring(0,32)
        $info.Environment['LK_TEST_OTHER']=$rows[0].Substring(0,32)
        if ($tool -eq 'fzf') {$info.Environment['LK_TEST_FZF']=(Get-Command fzf.exe).Source}
        else {$info.Environment['LK_TEST_BR']=(Resolve-Path "$PSScriptRoot/../build/tools/x86_64-pc-windows-gnu/broot.exe").Path}
        $p=[Diagnostics.Process]::Start($info)
        try {
            if (!$p.WaitForExit(30000) -or $p.ExitCode) {throw "$tool keyboard test failed"}
        } finally {
            if (!$p.HasExited) {$p.Kill($true)}
            $p.Dispose()
        }
    }
} finally { Pop-Location }
