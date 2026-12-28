# Windows PowerShell, synthetic kdbxweb outputs from history_tags.mjs only.
param([Parameter(Mandatory)][string]$Directory)
$ErrorActionPreference='Stop'
[void][Reflection.Assembly]::LoadFrom("$env:ProgramFiles/KeePass Password Safe 2/KeePass.exe")
$key=[KeePassLib.Keys.CompositeKey]::new()
$key.AddUserKey([KeePassLib.Keys.KcpPassword]::new('synthetic-only'))
foreach($name in '0.kdbx','0.kdbx.edited','-1.kdbx.edited'){
    $db=[KeePassLib.PwDatabase]::new()
    try {
        $path=Join-Path $Directory $name
        $db.Open([KeePassLib.Serialization.IOConnectionInfo]::FromPath($path),$key,$null)
        $entry=$db.RootGroup.Entries.GetAt(0)
        $expected=[int]($name -eq '0.kdbx.edited')
        if($entry.History.UCount -ne $expected){throw "History count $name"}
        if($expected){$entry=$entry.History.GetAt(0)}
        if($entry.Tags.Count -ne 6 -or $entry.GetSize() -ne 480){throw "KeePass tags=$($entry.Tags.Count) bytes=$($entry.GetSize())"}
        "PASS KeePass tags $name"
    } finally {$db.Close()}
}
