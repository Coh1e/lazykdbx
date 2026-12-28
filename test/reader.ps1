# Run in PowerShell 7. Only the fixture writer uses KeePass.
$ErrorActionPreference='Stop'
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run the reader checks with a non-elevated token'
}
$work=Join-Path $PSScriptRoot "../build/$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory $work | Out-Null
Copy-Item "$PSScriptRoot/../build/cli/lazykdbx.exe" $work
function Invoke-Reader([string[]]$Arguments,[int]$Expected=0,[string]$Password='synthetic-密') {
    $info=[Diagnostics.ProcessStartInfo]::new((Join-Path $work 'lazykdbx.exe'))
    $info.WorkingDirectory=$work
    $info.Environment['PATH']="$env:SystemRoot\System32"
    $info.UseShellExecute=$false
    $info.RedirectStandardInput=$info.RedirectStandardOutput=$info.RedirectStandardError=$true
    $info.StandardInputEncoding=$info.StandardOutputEncoding=[Text.UTF8Encoding]::new($false)
    foreach ($arg in $Arguments) { $info.ArgumentList.Add($arg) }
    $p=[Diagnostics.Process]::Start($info)
    try {
        $p.StandardInput.WriteLine($Password)
        $p.StandardInput.Close()
        $out=$p.StandardOutput.ReadToEnd()
        $err=$p.StandardError.ReadToEnd()
        $p.WaitForExit()
        if ($p.ExitCode -ne $Expected -or ($Expected -and $out.Length)) {
            throw "$Arguments expected $Expected got $($p.ExitCode) $err"
        }
        return $out
    } finally { $p.Dispose() }
}
powershell.exe -NoProfile -File "$PSScriptRoot/fixtures.ps1" -Directory $work
if ($LASTEXITCODE) { throw 'fixture writer failed' }
foreach ($mode in 'AES','D','ID') {
    $file="$mode.kdbx"
    $rows=(Invoke-Reader @('list',$file)).TrimEnd().Split([char]10)
    if ($rows.Count -ne 2 -or $rows[0] -eq $rows[1]) { throw 'identity or history' }
    foreach ($i in 1,2) {
        if ($rows[$i-1] -cnotmatch '^([0-9a-f]{32})\tsame-名$') { throw 'title' }
        $id=$Matches[1]
        if ((Invoke-Reader @('get',$file,$id,'Password','1')) -cne 'previous') {throw 'historical password'}
        if ((Invoke-Reader @('get',$file,$id,'Title','1')) -cne 'same-名') {throw 'historical title'}
        Invoke-Reader @('get',$file,$id,'Password','2') 5 | Out-Null
        Invoke-Reader @('get',$file,$id,'Password','0') 64 | Out-Null
        if ((Invoke-Reader @('get',$file,$id,'Password')) -cne "current-$i-密") { throw 'protected field' }
    }
    Invoke-Reader @('list',$file) 3 'incorrect' | Out-Null
    "PASS $mode duplicate titles, UUID, history alignment, protected UTF-8 password, wrong key"
}
Invoke-Reader @('get','ID.kdbx',$id,'Missing') 5 | Out-Null
$large=[IO.File]::ReadAllBytes((Join-Path $work 'ID.kdbx'))
if ([BitConverter]::ToUInt32($large,8) -ne 0x40001 -or $large.Length -le 1048576) {
    throw 'expected a KDBX 4.1 fixture spanning multiple blocks'
}
$large[-45]=$large[-45] -bxor 1
[IO.File]::WriteAllBytes((Join-Path $work 'bad.kdbx'),$large)
Invoke-Reader @('get','bad.kdbx',$id,'Password') 1 | Out-Null
'PASS KDBX 4.1 later block corruption rejected before field output'
$data=[IO.File]::ReadAllBytes((Join-Path $work 'AES.kdbx'))
foreach ($offset in 49,($data.Length-50),($data.Length-35)) {
    $copy=$data.Clone()
    $copy[$offset]=$copy[$offset] -bxor 1
    [IO.File]::WriteAllBytes((Join-Path $work 'bad.kdbx'),$copy)
    Invoke-Reader @('list','bad.kdbx') 1 | Out-Null
}
foreach ($bad in @($data[0..($data.Length-2)],($data+0))) {
    [IO.File]::WriteAllBytes((Join-Path $work 'bad.kdbx'),$bad)
    Invoke-Reader @('list','bad.kdbx') 1 | Out-Null
}
if (Get-ChildItem $work | Where-Object Extension -NotIn '.exe','.kdbx') { throw 'unexpected file' }
'PASS header, ciphertext, end tag, truncation, trailing bytes rejected without stdout'
