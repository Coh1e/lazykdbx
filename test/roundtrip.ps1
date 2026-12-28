$ErrorActionPreference = 'Stop'
$lib = Join-Path $env:ProgramFiles 'KeePass Password Safe 2/KeePass.exe'
[void][Reflection.Assembly]::LoadFrom($lib)
$key = [KeePassLib.Keys.CompositeKey]::new()
$key.AddUserKey([KeePassLib.Keys.KcpPassword]::new('synthetic-only'))
$db = [KeePassLib.PwDatabase]::new()
$work = Join-Path $PSScriptRoot ('../build/' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
Push-Location $work
try {
    $db.New([KeePassLib.Serialization.IOConnectionInfo]::FromPath((Join-Path $PWD 'input.kdbx')), $key)
    $db.KdfParameters = [KeePassLib.Cryptography.KeyDerivation.AesKdf]::new().GetDefaultParameters()
    $trash = [KeePassLib.PwGroup]::new($true,$true)
    $trash.Name = 'synthetic trash'
    $db.RootGroup.AddGroup($trash,$true)
    $db.RecycleBinEnabled = $true
    $db.RecycleBinUuid = $trash.Uuid
    $removed = [KeePassLib.PwEntry]::new($true,$true)
    $trash.AddEntry($removed,$true)
    $removedId = $removed.Uuid.ToHexString()
    foreach ($user in 'first','second') {
        $e = [KeePassLib.PwEntry]::new($true,$true)
        $db.RootGroup.AddEntry($e,$true)
        $e.Strings.Set('Title',[KeePassLib.Security.ProtectedString]::new($false,'same'))
        $e.Strings.Set('UserName',[KeePassLib.Security.ProtectedString]::new($false,$user))
        $e.Strings.Set('Custom',[KeePassLib.Security.ProtectedString]::new($true,'test-field'))
        if ($user -eq 'first') {
            $id = $e.Uuid.ToHexString()
            $e.Binaries.Set('sample',[KeePassLib.Security.ProtectedBinary]::new($false,[byte[]](0,1,255)))
            $e.CreateBackup($db)
            $e.Binaries.Set('sample',[KeePassLib.Security.ProtectedBinary]::new($false,[byte[]](2,3,254)))
        }
    }
    $db.Save($null)
    $db.Close()
    node (Join-Path $PSScriptRoot 'roundtrip.cjs')
    if ($LASTEXITCODE) { throw 'Independent writer failed' }
    $db.Open([KeePassLib.Serialization.IOConnectionInfo]::FromPath((Join-Path $PWD 'output.kdbx')), $key, $null)
    $one = $db.RootGroup.Entries.GetAt(0)
    $two = $db.RootGroup.Entries.GetAt(1)
    $bin = $db.RootGroup.Groups.GetAt(0)
    if (!$db.RecycleBinEnabled -or $db.RecycleBinUuid.ToHexString() -ne $bin.Uuid.ToHexString() -or $bin.Entries.GetAt(0).Uuid.ToHexString() -ne $removedId) { throw 'Recycle bin mismatch' }
    if ($one.Uuid.ToHexString() -ne $id -or $two.Strings.ReadSafe('UserName') -ne 'second') { throw 'Identity mismatch' }
    if ($one.Strings.ReadSafe('Notes') -ne 'edited by independent writer' -or $one.Strings.ReadSafe('Custom') -ne 'test-field') { throw 'Field mismatch' }
    if (($one.Binaries.Get('sample').ReadData() -join ',') -ne '2,3,254') { throw 'Attachment changed' }
    if (($one.History.GetAt(0).Binaries.Get('sample').ReadData() -join ',') -ne '0,1,255') { throw 'History changed' }
    'PASS KeePass -> kdbxweb -> KeePass'
    $reader=Join-Path $PSScriptRoot '../build/cli/lazykdbx.exe'
    if (Test-Path $reader) {
        foreach ($file in 'input.kdbx','output.kdbx') {
            $field='synthetic-only' | & $reader get $file $id Custom
            if ($LASTEXITCODE -or $field -cne 'test-field') { throw "C reader mismatch: $file" }
        }
        $note='synthetic-only' | & $reader get output.kdbx $id Notes
        if ($LASTEXITCODE -or $note -cne 'edited by independent writer') { throw 'C reader edit mismatch' }
        'PASS C reader on both KeePass and kdbxweb output'
    }
} finally {
    $db.Close()
    Pop-Location
}
