# Windows PowerShell, independent KeePass assembly, only synthetic create.ps1 output.
param([Parameter(Mandatory)][string]$Directory)
$ErrorActionPreference='Stop'
[void][Reflection.Assembly]::LoadFrom("$env:ProgramFiles/KeePass Password Safe 2/KeePass.exe")
function Read-TestVault($Name) {
    $key=[KeePassLib.Keys.CompositeKey]::new()
    $key.AddUserKey([KeePassLib.Keys.KcpPassword]::new('synthetic-create'))
    $db=[KeePassLib.PwDatabase]::new()
    $db.Open([KeePassLib.Serialization.IOConnectionInfo]::FromPath((Join-Path $Directory "$Name.kdbx")),$key,$null)
    return $db
}
$removed=Read-TestVault 'removed'
try {
    $item=$removed.RootGroup.Entries.GetAt(0)
    $key='Extra & Field'
    $past=$item.History.GetAt(2).Strings.Get($key)
    if ($item.Strings.Exists($key) -or !$past.IsProtected -or $past.ReadString() -cne 'custom-value') {throw 'protected history'}
} finally {$removed.Close()}
$trash=Read-TestVault 'trash'
$moved=Read-TestVault 'moved'
$managed=Read-TestVault 'managed'
$restored=Read-TestVault 'group-back'
try {
    $folder=$trash.RootGroup.Groups.GetAt(0)
    $bin=$trash.RootGroup.Groups.GetAt(1)
    $before=$bin.Entries.GetAt(0)
    $after=$moved.RootGroup.Entries.GetAt(0)
    if (!$bin.Uuid.Equals($trash.RecycleBinUuid) -or !$before.PreviousParentGroup.Equals($folder.Uuid) -or
        !$after.PreviousParentGroup.Equals($bin.Uuid) -or !$before.Uuid.Equals($after.Uuid)) {throw 'native move parents'}
    if ($after.LocationChanged -le $before.LocationChanged -or
        $before.LastModificationTime -ne $after.LastModificationTime -or
        $after.History.UCount -ne 1 -or $after.History.GetAt(0).Strings.ReadSafe('Title') -cne 'Old' -or
        !$after.History.GetAt(0).PreviousParentGroup.Equals([KeePassLib.PwUuid]::Zero)) {throw 'native move timestamps/history'}
    $group=$managed.RootGroup.Groups.GetAt(0)
    $entry=$group.Groups.GetAt(0).Entries.GetAt(0)
    $back=$restored.RootGroup.FindGroup($group.Uuid,$true)
    if (!$entry.PreviousParentGroup.Equals($managed.RootGroup.Uuid)) {throw 'entry parent'}
    if (!$back.PreviousParentGroup.Equals($restored.RecycleBinUuid)) {throw 'group parent'}
    if (!$back.Uuid.Equals($group.Uuid)) {throw 'group id'}
    if ($back.LocationChanged -lt $group.LocationChanged) {throw 'group location'}
    if ($group.LastModificationTime -lt $group.CreationTime) {throw 'group modification'}
    if ($entry.History.UCount -ne 2) {throw 'history count'}
    if ($entry.History.GetAt(1).Strings.ReadSafe('Title') -cne 'Initial') {throw 'history title'}
    'PASS KeePass verified KDBX 4.1 previous parents, location and modification times, unchanged historical versions'
} finally {
    $trash.Close();$moved.Close();$managed.Close();$restored.Close()
}
