# Windows PowerShell and the independent KeePass reader. All inputs synthetic.
param([Parameter(Mandatory)][string]$Directory,[string]$Result='result.kdbx')
$ErrorActionPreference='Stop'
[void][Reflection.Assembly]::LoadFrom("$env:ProgramFiles/KeePass Password Safe 2/KeePass.exe")
function Read-Database($File,$Password) {
    $key=[KeePassLib.Keys.CompositeKey]::new()
    $key.AddUserKey([KeePassLib.Keys.KcpPassword]::new($Password))
    $vault=[KeePassLib.PwDatabase]::new()
    $vault.Open([KeePassLib.Serialization.IOConnectionInfo]::FromPath((Join-Path $Directory $File)),$key,$null)
    return $vault
}
foreach ($mode in 'AES','D','ID') {
    $pw="synthetic-$([char]0x5bc6)"
    $before=Read-Database "$mode.kdbx" $pw
    $move=Read-Database "$mode-move.kdbx" $pw
    try {
        $target=$move.RootGroup.FindEntry($before.RootGroup.Entries.GetAt(0).Uuid,$true)
        $v=[BitConverter]::ToUInt32([IO.File]::ReadAllBytes((Join-Path $Directory "$mode.kdbx")),8)
        $expected=if ($v -eq 0x40001) {$before.RootGroup.Uuid} else {[KeePassLib.PwUuid]::Zero}
        if ($target.ParentGroup.Name -cne 'Destination' -or !$target.PreviousParentGroup.Equals($expected) -or
            $target.History.UCount -ne 1 -or $target.Strings.ReadSafe('Password') -cne "current-1-$([char]0x5bc6)") {
            throw "move compatibility $mode"
        }
        "PASS KeePass move $mode version $v parent, field and history"
    } finally {$move.Close()}
    $changed=Read-Database "$mode-rekey.kdbx" "new-$([char]0x5bc6)-test"
    try {
        $first=$changed.RootGroup.Entries.GetAt(0)
        if (!$before.DataCipherUuid.Equals($changed.DataCipherUuid) -or
            !$before.KdfParameters.KdfUuid.Equals($changed.KdfParameters.KdfUuid) -or
            ($changed.MasterKeyChanged.ToUniversalTime()-[DateTime]::UtcNow).Duration().TotalMinutes -gt 10 -or
            $first.History.UCount -ne 1 -or
            $first.Strings.ReadSafe('Password') -cne "current-1-$([char]0x5bc6)") {throw "rekey mismatch $mode"}
        if ($mode -eq 'ID' -and $first.Binaries.Get('large').Length -ne 1100000) {throw 'rekey attachment'}
        "PASS KeePass opened $mode with new password, verified metadata and existing history"
    } finally { $changed.Close() }
    $after=Read-Database "$mode-edited.kdbx" $pw
    try {
        if (!$before.DataCipherUuid.Equals($after.DataCipherUuid) -or
            !$before.KdfParameters.KdfUuid.Equals($after.KdfParameters.KdfUuid) -or
            $before.Compression -ne $after.Compression) {throw 'changed format parameters'}
        $a=$after.RootGroup.Entries.GetAt(0)
        $b=$after.RootGroup.Entries.GetAt(1)
        if ($a.Strings.ReadSafe('Password') -cne "changed-$([char]0x5bc6)-0123456789" -or
            !$a.Strings.Get('Password').IsProtected -or
            $a.History.UCount -ne 2 -or
            $a.History.GetAt(0).Strings.ReadSafe('Password') -cne 'previous' -or
            $a.History.GetAt(1).Strings.ReadSafe('Password') -cne "current-1-$([char]0x5bc6)" -or
            $b.Strings.ReadSafe('Password') -cne "current-2-$([char]0x5bc6)" -or
            $b.History.UCount -ne 1 -or $a.LastModificationTime.Year -ne [DateTime]::UtcNow.Year) {
            throw "field or native history mismatch $mode"
        }
        if ($mode -eq 'ID' -and $a.Binaries.Get('large').Length -ne 1100000) {throw 'large attachment'}
        "PASS KeePass opened $mode with changed protected value, two historical versions and intact sibling"
    } finally { $before.Close();$after.Close() }
}
$before=Read-Database 'base.kdbx' 'synthetic-only'
$after=Read-Database $Result 'synthetic-only'
try {
    $a=$after.RootGroup.Entries.GetAt(0)
    $b=$after.RootGroup.Entries.GetAt(1)
    if (!$after.RecycleBinEnabled -or !$after.RecycleBinUuid.Equals($before.RecycleBinUuid) -or
        !$after.RootGroup.Groups.GetAt(0).Entries.GetAt(0).Uuid.Equals($before.RootGroup.Groups.GetAt(0).Entries.GetAt(0).Uuid) -or
        !$a.Uuid.Equals($before.RootGroup.Entries.GetAt(0).Uuid) -or
        !$b.Uuid.Equals($before.RootGroup.Entries.GetAt(1).Uuid) -or $b.Strings.ReadSafe('Title') -cne 'same' -or
        $a.Strings.ReadSafe('Custom') -cne 'field after edit' -or
        $a.Strings.ReadSafe('Notes') -cne 'edited by independent writer' -or
        $a.History.UCount -ne 3 -or $a.History.GetAt(1).Strings.ReadSafe('Custom') -cne 'test-field' -or
        $a.History.GetAt(2).Strings.ReadSafe('Title') -cne 'same' -or
        ($a.Binaries.Get('sample').ReadData() -join ',') -ne '2,3,254' -or
        ($a.History.GetAt(0).Binaries.Get('sample').ReadData() -join ',') -ne '0,1,255' -or
        ($a.History.GetAt(2).Binaries.Get('sample').ReadData() -join ',') -ne '2,3,254') {
        throw 'UUID, history, recycle bin, fields or attachments mismatch'
    }
    'PASS KeePass verified both UUIDs, recycle bin, metadata, historical and current attachments'
} finally { $before.Close();$after.Close() }
$restored=Read-Database 'restored-entry.kdbx' 'synthetic-only'
try {
    $one=$restored.RootGroup.Entries.GetAt(0)
    $two=$restored.RootGroup.Entries.GetAt(1)
    if ($one.History.UCount -ne 4 -or $one.Strings.ReadSafe('Title') -cne 'same' -or
        $one.Strings.ReadSafe('Custom') -cne 'test-field' -or
        $one.History.GetAt(3).Strings.ReadSafe('Custom') -cne 'field after edit' -or
        ($one.Binaries.Get('sample').ReadData() -join ',') -ne '0,1,255' -or
        ($one.History.GetAt(3).Binaries.Get('sample').ReadData() -join ',') -ne '2,3,254' -or
        $two.Strings.ReadSafe('UserName') -cne 'second' -or $two.History.UCount -ne 0) {
        throw 'entry restore or sibling mismatch'
    }
    'PASS KeePass verified entry restore, attachment, before-restore backup and unaffected sibling'
} finally {$restored.Close()}
