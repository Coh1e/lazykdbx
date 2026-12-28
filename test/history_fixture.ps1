# Windows PowerShell with KeePassLib. Synthetic single-entry files only.
param([Parameter(Mandatory)][string]$Directory,[switch]$Verify)
$ErrorActionPreference='Stop'
[void][Reflection.Assembly]::LoadFrom("$env:ProgramFiles/KeePass Password Safe 2/KeePass.exe")
$key=[KeePassLib.Keys.CompositeKey]::new()
$key.AddUserKey([KeePassLib.Keys.KcpPassword]::new('fixture'))
foreach($mode in 'items','size','enabled','bounded','exact','below') {
    $db=[KeePassLib.PwDatabase]::new()
    try {
        if(!$Verify) {
            $file=Join-Path $Directory "$mode.kdbx"
            if(Test-Path $file){throw 'Fixture exists'}
            $db.New([KeePassLib.Serialization.IOConnectionInfo]::FromPath($file),$key)
            $db.RootGroup.Tags.Add('4.1')
            $e=[KeePassLib.PwEntry]::new($true,$true)
            $db.RootGroup.AddEntry($e,$true)
            $e.Strings.Set('Title',[KeePassLib.Security.ProtectedString]::new($false,'before'))
            $e.Strings.Set('Password',[KeePassLib.Security.ProtectedString]::new($true,'old'))
            if($mode -eq 'items'){$db.HistoryMaxItems=0}
            if($mode -eq 'size'){$db.HistoryMaxSize=0}
            if($mode -in 'exact','below'){
                $unicode=[char]0x5bc6+[string][char]::ConvertFromUtf32(0x1f512)
                $e.Strings.Set('Custom',[KeePassLib.Security.ProtectedString]::new($true,"$unicode&<>"))
                $e.Strings.Set('Notes',[KeePassLib.Security.ProtectedString]::new($false,"$unicode&<>"))
                $e.Binaries.Set('blob',[KeePassLib.Security.ProtectedBinary]::new($true,[byte[]]::new(337)))
                $e.OverrideUrl='url&test'
                $e.Tags.Add('first')
                $e.Tags.Add('second:part')
                $e.CustomData.Set('demo','sample')
                $e.AutoType.DefaultSequence='{TAB}'
                $e.AutoType.Add([KeePassLib.Collections.AutoTypeAssociation]::new('window','{ENTER}'))
                $db.HistoryMaxItems=-1
                $db.HistoryMaxSize=2*[long]$e.GetSize()-[int]($mode -eq 'below')
                "KeePass $mode limit=$($db.HistoryMaxSize)"
            } elseif($mode -eq 'bounded'){
                $db.HistoryMaxItems=3
                foreach($version in '2024-a','2021-b','2021-c'){
                    $e.LastModificationTime=[datetime]::new([int]$version.Substring(0,4),1,1,0,0,0,[DateTimeKind]::Utc)
                    $e.Strings.Set('Password',[KeePassLib.Security.ProtectedString]::new($true,$version))
                    $e.CreateBackup($db)
                }
                $e.LastModificationTime=[datetime]::new(2023,1,1,0,0,0,[DateTimeKind]::Utc)
                $e.Strings.Set('Password',[KeePassLib.Security.ProtectedString]::new($true,'old'))
            } else {
                $e.CreateBackup($db)
                if($e.History.UCount -ne [int]($mode -eq 'enabled')){throw "KeePass baseline $mode"}
            }
            $db.Save($null)
        } else {
            $file=Join-Path $Directory "$mode-renamed.kdbx"
            $db.Open([KeePassLib.Serialization.IOConnectionInfo]::FromPath($file),$key,$null)
            $e=$db.RootGroup.Entries.GetAt(0)
            if($e.Strings.ReadSafe('Title') -ne 'after' -or $e.Strings.ReadSafe('Password') -ne 'new'){throw 'Current values'}
            $expected=@{items=0;size=0;enabled=3;bounded=3;exact=2;below=1}
            if($e.History.UCount -ne $expected[$mode]){throw "Unexpected history count $mode $($e.History.UCount)"}
            if($mode -in 'exact','below'){
                if($e.History.GetAt(0).Strings.ReadSafe('Password') -ne $(if($mode -eq 'exact'){'old'}else{'new'})){throw 'Wrong size eviction'}
                if($e.History.GetAt(0).Binaries.Get('blob').Length -ne 337){throw 'Attachment lost'}
            }
            if($mode -eq 'bounded'){
                $values=0..2 | ForEach-Object {$e.History.GetAt($_).Strings.ReadSafe('Password')}
                if($db.HistoryMaxItems -ne 3 -or ($values -join ',') -ne '2024-a,old,new'){throw 'KeePass bounded versions'}
            }
            if(($db.HistoryMaxItems -eq 0) -ne ($mode -eq 'items') -or ($db.HistoryMaxSize -eq 0) -ne ($mode -eq 'size')){throw 'Policy changed'}
            "PASS KeePass $mode"
        }
    } finally {$db.Close()}
}
