# Use only with test/windows_console.c --tui output.
param([Parameter(Mandatory)][string]$Directory)
$ErrorActionPreference='Stop'
[void][Reflection.Assembly]::LoadFrom("$env:ProgramFiles/KeePass Password Safe 2/KeePass.exe")
$key=[KeePassLib.Keys.CompositeKey]::new()
$key.AddUserKey([KeePassLib.Keys.KcpPassword]::new('synthetic-tui'))
$db=[KeePassLib.PwDatabase]::new()
try {
    $db.Open([KeePassLib.Serialization.IOConnectionInfo]::FromPath((Join-Path $Directory 'tui.kdbx')),$key,$null)
    $entry=$db.RootGroup.Entries.GetAt(0)
    if ($entry.Strings.ReadSafe('Title') -cne 'TuiCase' -or $entry.History.UCount -ne 2) {throw 'current title or history count'}
    if ($entry.History.GetAt(0).Strings.ReadSafe('Title') -cne 'TuiCase') {throw 'original version missing'}
    $previous=$entry.History.GetAt(1)
    if ($previous.Strings.ReadSafe('Title') -cne 'SecondTitle') {throw 'pre-restore entry missing'}
    if ($previous.CustomData.Get('lazykdbx.RestoredVersion.v1') -cne '1') {throw 'missing restore event'}
    if ($entry.CustomData.Get('lazykdbx.RestoredVersion.v1')) {throw 'restore marker leaked into current entry'}
    'PASS KeePass verified restore event, original and pre-restore snapshots'
} finally {$db.Close()}
