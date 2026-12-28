# Optional independent readers. No installation or PATH changes.
$ErrorActionPreference='Stop'
$dir=New-Item -ItemType Directory -Force "$PSScriptRoot/../build/tools"
function Expand-TestTool($Archive,$Url,$Digest,$Expected,$Member) {
    $zip=Join-Path $dir.FullName $Archive
    if (!(Test-Path -LiteralPath $zip)) {Invoke-WebRequest -Uri $Url -OutFile $zip}
    if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $Digest) {
        throw "Unexpected SHA256 for $Archive"
    }
    $dest=Join-Path $dir.FullName $Expected
    if (!(Test-Path -LiteralPath $dest)) {
        if (Test-Path -LiteralPath (Split-Path $dest)) {throw "Incomplete extraction for $Archive"}
        $items=@()
        if ($Member) {$items+= $Expected}
        tar.exe -xf $zip -C $dir.FullName @items
        if ($LASTEXITCODE -or !(Test-Path -LiteralPath $dest)) {throw "Cannot unpack $Archive"}
    }
    "Archive verified, found $Expected"
}
Expand-TestTool broot.zip 'https://github.com/Canop/broot/releases/download/v1.63.0/broot_1.63.0.zip' 'f13dfbfbeb4069afda24ca336b8869b87266bc3ff439361d02da45d3c5be5d2e' 'x86_64-pc-windows-gnu/broot.exe' $true
Expand-TestTool xc.zip 'https://github.com/keepassxreboot/keepassxc/releases/download/2.8.0/KeePassXC-2.8.0-x64.zip' '48ff4f088e9ce70e241da1270e5081528dba77c38b17dae4aa6690ffc50fc828' 'KeePassXC-2.8.0-x64/keepassxc-cli.exe' $false
