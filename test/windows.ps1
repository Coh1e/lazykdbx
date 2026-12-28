param([switch]$Realtime,[switch]$Mapped,[switch]$LiveView,[switch]$Concurrent,[switch]$PeerProcess,[switch]$Direct,[switch]$Small,[switch]$Oplock,[switch]$Offline)
if ($Offline -and $PSBoundParameters.Count -gt 1) { throw "Choose one probe mode" }
if ($Oplock -and ($Small -or $Direct -or $PeerProcess -or $Concurrent -or $Mapped -or $LiveView -or $Realtime)) { throw "Choose one probe mode" }
if ($Small -and ($Direct -or $PeerProcess -or $Concurrent -or $Mapped -or $LiveView -or $Realtime)) { throw "Choose one probe mode" }
if ($Direct -and ($PeerProcess -or $Concurrent -or $Mapped -or $LiveView -or $Realtime)) { throw "Choose one probe mode" }
if ($PeerProcess -and ($Concurrent -or $Mapped -or $LiveView -or $Realtime)) { throw "Choose one probe mode" }
if ($Concurrent -and ($Mapped -or $LiveView -or $Realtime)) { throw "Choose one probe mode" }
if (($Mapped -and $Realtime) -or ($LiveView -and ($Mapped -or $Realtime))) {throw "Choose one probe mode"}
$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '..')
try {
    New-Item -ItemType Directory -Force build | Out-Null
    $header = 'build/cfapi.h'
    if (!(Test-Path -LiteralPath $header)) {
        Invoke-WebRequest -Uri 'https://raw.githubusercontent.com/microsoft/win32metadata/main/generation/WinSDK/RecompiledIdlHeaders/um/cfapi.h' -OutFile $header
    }
    if ((Get-FileHash $header).Hash -ne '9926AB4F658D2E84F10C82BB90EF8026FCFC79F16E06CBC4340106CBABAE3E89') {
        throw 'Unexpected Windows SDK header. Review the SDK version before building.'
    }
    gcc -std=c11 -O2 -Wall -Wextra -Werror test/read_gate.c -o build/read_gate.exe
    if ($LASTEXITCODE) { throw 'gate build failed' }
    ./build/read_gate.exe
    if ($LASTEXITCODE) { throw 'gate check failed' }
    gcc -std=c11 -O2 -Wall -Wextra -Werror -isystem build test/cloud_files.c -o build/cloud_files.exe
    if ($LASTEXITCODE) { throw 'CfAPI build failed' }
    if ($Offline) { ./build/cloud_files.exe --offline } elseif ($Oplock) { ./build/cloud_files.exe --oplock } elseif ($Small) { ./build/cloud_files.exe --small } elseif ($Direct) { ./build/cloud_files.exe --direct } elseif ($PeerProcess) { ./build/cloud_files.exe --process } elseif ($Concurrent) { ./build/cloud_files.exe --concurrent } elseif ($Realtime) { ./build/cloud_files.exe --realtime } elseif ($LiveView) { ./build/cloud_files.exe --live } elseif ($Mapped) { ./build/cloud_files.exe --mapped } else { ./build/cloud_files.exe }
    $result = $LASTEXITCODE
    if ($result -eq 1) { Write-Warning 'CfAPI failed the selected probe requirement.' }
    if ($result -gt 1) { throw "Incomplete experiment (exit $result)" }
} finally {
    Pop-Location
}
exit $result
