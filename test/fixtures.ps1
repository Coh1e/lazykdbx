# Windows PowerShell, KeePass 2. Synthetic fixtures only.
param([Parameter(Mandatory)][string]$Directory)
$ErrorActionPreference='Stop'
[void][Reflection.Assembly]::LoadFrom("$env:ProgramFiles/KeePass Password Safe 2/KeePass.exe")
$key=[KeePassLib.Keys.CompositeKey]::new()
$key.AddUserKey([KeePassLib.Keys.KcpPassword]::new("synthetic-$([char]0x5bc6)"))
foreach ($mode in 'AES','D','ID') {
    $db=[KeePassLib.PwDatabase]::new()
    try {
        $path=Join-Path $Directory "$mode.kdbx"
        $db.New([KeePassLib.Serialization.IOConnectionInfo]::FromPath($path),$key)
        if ($mode -eq 'AES') {
            $db.KdfParameters=[KeePassLib.Cryptography.KeyDerivation.AesKdf]::new().GetDefaultParameters()
        } else {
            $db.KdfParameters=[KeePassLib.Cryptography.KeyDerivation.Argon2Kdf]::new(
                [KeePassLib.Cryptography.KeyDerivation.Argon2Type]$mode).GetDefaultParameters()
        }
        if ($mode -eq 'ID') {
            $db.DataCipherUuid=[KeePassLib.Cryptography.Cipher.ChaCha20Engine]::new().CipherUuid
            $db.Compression=[KeePassLib.PwCompressionAlgorithm]::None
            $db.RootGroup.Tags.Add('v4.1')
        }
        foreach ($i in 1,2) {
            $e=[KeePassLib.PwEntry]::new($true,$true)
            $db.RootGroup.AddEntry($e,$true)
            $e.Strings.Set('Title',[KeePassLib.Security.ProtectedString]::new($false,"same-$([char]0x540d)"))
            $e.Strings.Set('Custom',[KeePassLib.Security.ProtectedString]::new($true,('x'*137)))
            if ($mode -eq 'AES' -and $i -eq 1) {
                $e.Strings.Set('Long',[KeePassLib.Security.ProtectedString]::new($true,('y'*100003)))
            }
            $e.Strings.Set('Password',[KeePassLib.Security.ProtectedString]::new($true,'previous'))
            $e.CreateBackup($db)
            if ($mode -eq 'ID' -and $i -eq 1) {
                $blob=[byte[]]::new(1100000)
                $e.Binaries.Set('large',[KeePassLib.Security.ProtectedBinary]::new($false,$blob))
            }
            $e.Strings.Set('Password',[KeePassLib.Security.ProtectedString]::new($true,"current-$i-$([char]0x5bc6)"))
        }
        $db.Save($null)
    } finally { $db.Close() }
}
