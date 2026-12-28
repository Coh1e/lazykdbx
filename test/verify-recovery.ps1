# Windows PowerShell. Use the independent reader only on synthetic exports.
param([Parameter(Mandatory)][string]$Directory)
$ErrorActionPreference='Stop'
[void][Reflection.Assembly]::LoadFrom("$env:ProgramFiles/KeePass Password Safe 2/KeePass.exe")
$pw=@("synthetic-$([char]0x5bc6)","new-$([char]0x5bc6)-test")
foreach ($mode in 'AES','D','ID') {
    $identities=@()
    foreach ($i in 0,1) {
        $key=[KeePassLib.Keys.CompositeKey]::new()
        $key.AddUserKey([KeePassLib.Keys.KcpPassword]::new($pw[$i]))
        $db=[KeePassLib.PwDatabase]::new()
        $path=Join-Path $Directory "$mode-$i.kdbx"
        $db.Open([KeePassLib.Serialization.IOConnectionInfo]::FromPath($path),$key,$null)
        try {
            $entries=$db.RootGroup.Entries
            if ($entries.UCount -ne 2) {throw 'Entry count'}
            foreach ($j in 0,1) {
                $entry=$entries.GetAt($j)
                if (!$i) {$identities+=$entry.Uuid.ToHexString()}
                if ($entry.Uuid.ToHexString() -cne $identities[$j] -or
                    $entry.Strings.ReadSafe('Password') -cne "current-$($j+1)-$([char]0x5bc6)" -or
                    !$entry.Strings.Get('Password').IsProtected -or $entry.History.UCount -ne 1 -or
                    $entry.History.GetAt(0).Strings.ReadSafe('Password') -cne 'previous') {
                    throw "Entry or history mismatch $mode $i $j"
                }
            }
            if ($mode -eq 'ID' -and $entries.GetAt(0).Binaries.Get('large').Length -ne 1100000) {
                throw 'Large attachment lost'
            }
        } finally {$db.Close()}
    }
    "PASS KeePass $mode both exports, UUIDs, protected fields and history"
}
