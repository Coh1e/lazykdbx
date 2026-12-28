$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    New-Item -Force -ItemType Directory build/deps | Out-Null
    function Get-Source($Name, $Url, $Sha, $Folder) {
        $path = "build/deps/$Name"
        if (!(Test-Path $path)) {
            curl.exe --fail --silent --show-error --location --proto '=https' $Url -o $path
            if ($LASTEXITCODE) { throw "Download failed: $Name" }
        }
        if ((Get-FileHash $path).Hash -ne $Sha) { throw "Unexpected hash: $Name" }
        if ($Folder) {
            tar.exe -xf $path -C build/deps $Folder
            if ($LASTEXITCODE) { throw "Extract failed: $Name" }
        }
    }
    $mono = 'https://raw.githubusercontent.com/LoupVaillant/Monocypher/4.0.2/src'
    Get-Source monocypher.c "$mono/monocypher.c" 02174117935699D418443C75A558A287DEB06EF8CF7C1ADCED61D9047D2F323D
    Get-Source monocypher.h "$mono/monocypher.h" FCAF6ED771358BB4F40FBA016F6518AE86EC02B1B877D2CC35AD92D3A26FD7B3
    Get-Source z.tar.gz https://codeload.github.com/madler/zlib/tar.gz/refs/tags/v1.3.2 B99A0B86C0BA9360EC7E78C4F1E43B1CBDF1E6936C8FA0F6835C0CD694A495A1 zlib-1.3.2
    Get-Source xml.tar.gz https://codeload.github.com/libexpat/libexpat/tar.gz/refs/tags/R_2_8_1 C999C8E5A345C70C7EBC2E1BCF5F156F98D363243F594660582691DA0F423504 libexpat-R_2_8_1/expat
    cmake -S . -B build/cli -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=gcc
    if ($LASTEXITCODE) { throw 'Configure failed' }
    cmake --build build/cli --target lazykdbx
    if ($LASTEXITCODE) { throw 'Build failed' }
} finally { Pop-Location }
