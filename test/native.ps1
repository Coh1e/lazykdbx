# PowerShell 7, MinGW-w64. All fixtures are synthetic. No installs or mounts.
param([switch]$Realtime, [switch]$Readers, [switch]$SkipPipes)
$ErrorActionPreference = 'Stop'
if (!$IsWindows) { throw 'Use native Windows PowerShell 7' }
if ($SkipPipes -and ($Readers -or $Realtime)) { throw 'These tests require pipes' }
Push-Location (Join-Path $PSScriptRoot '..')
try {
    New-Item -ItemType Directory -Force build/probes | Out-Null
    function Invoke-NativeCheck([string]$Name, [string[]]$Sources, [string[]]$Options = @()) {
        $target = "build/probes/$Name.exe"
        gcc -std=c11 -O2 -Wall -Wextra -Werror -static @Sources -o $target
        if ($LASTEXITCODE) { throw "$Name build failed" }
        & $target @Options
        if ($LASTEXITCODE) { throw "$Name failed ($LASTEXITCODE)" }
    }
    Invoke-NativeCheck read_gate @('test/read_gate.c')
    Invoke-NativeCheck output_writer @('test/output_writer.c','-lcrypt32')
    Invoke-NativeCheck peek_draw @('test/peek_draw.c','-lcrypt32')
    Invoke-NativeCheck windows_stream @('-DLK_TEST_WIPE','src/win32/locked_stream.c','test/windows_stream.c','-luuid','-lpsapi')
    Invoke-NativeCheck windows_proxy @('src/win32/locked_stream.c','test/windows_proxy.c','-lole32','-luuid','-lshell32','-loleaut32')
    Invoke-NativeCheck windows_deadline @('-DLK_TEST_CLOCK','src/win32/locked_stream.c','test/windows_deadline.c','-luuid')
    Invoke-NativeCheck windows_temporary @('test/windows_temporary.c')
    Invoke-NativeCheck windows_zero @('test/windows_zero.c','-ladvapi32')
    Invoke-NativeCheck windows_owner_exit @('test/windows_owner_exit.c')
    Invoke-NativeCheck windows_oplock @('test/windows_oplock.c')
    Invoke-NativeCheck windows_acl @('test/windows_acl.c','-ladvapi32')
    Invoke-NativeCheck windows_unlink @('test/windows_unlink.c')
    if (!$SkipPipes) {
        $options = @()
        if ($Realtime) { $options = @('--realtime') }
        Invoke-NativeCheck windows_channels @('test/windows_channels.c') $options
        ./build/probes/windows_channels.exe --capacity
        if ($LASTEXITCODE) { throw 'capacity probe failed' }
        if ($Readers) {
            & "$PSScriptRoot/pipe_paths.ps1"
            & "$PSScriptRoot/pipe_paths.ps1" -Direct
            & "$PSScriptRoot/pipe_paths.ps1" -Unlocked
        }
    }
} finally {
    Pop-Location
}
