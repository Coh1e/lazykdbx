# -Dialects responds only to the multi-protocol probe. Never select a dialect or enter session setup.
param([switch]$CheckNegotiate,[switch]$Dialects,[switch]$PolicyOnly)
$ErrorActionPreference='Stop'
function Read-FrameBytes($Stream,[int]$Size) {
    $bytes=[byte[]]::new($Size)
    $Stream.ReadExactly($bytes,0,$Size)
    return ,$bytes
}
function Read-Negotiate($Stream) {
    $header=Read-FrameBytes $Stream 4
    $length=($header[1]*65536)+($header[2]*256)+$header[3]
    if ($header[0] -or $length -lt 35 -or $length -gt 8192) {throw 'Invalid negotiate frame size'}
    $prefix=Read-FrameBytes $Stream 16
    $magic=[BitConverter]::ToUInt32($prefix,0)
    if ($magic -eq 0x424d53ff -and $prefix[4] -eq 114) {
        $rest=Read-FrameBytes $Stream ($length-16)
        if (![Text.Encoding]::ASCII.GetString($rest).Contains("SMB 2.???`0")) {throw 'No wildcard offered'}
        $reply=[byte[]]::new(132)
        $reply[3]=128
        ([byte[]](254,83,77,66)).CopyTo($reply,4)
        $reply[8]=64
        $reply[18]=1
        $reply[20]=1
        $reply[68]=65
        $reply[70]=3
        $reply[72]=255
        $reply[73]=2
        [guid]::NewGuid().ToByteArray().CopyTo($reply,76)
        foreach ($offset in 88,92,96) {$reply[4+$offset+2]=1}
        [BitConverter]::GetBytes([datetime]::UtcNow.ToFileTimeUtc()).CopyTo($reply,104)
        $reply[124]=128
        $Stream.Write($reply,0,$reply.Length)
        $header=Read-FrameBytes $Stream 4
        $length=($header[1]*65536)+($header[2]*256)+$header[3]
        if ($header[0] -or $length -lt 102 -or $length -gt 8192) {throw 'Invalid SMB2 frame size'}
        $prefix=Read-FrameBytes $Stream 16
    }
    if ([BitConverter]::ToUInt32($prefix,0) -ne 0x424d53fe -or
        [BitConverter]::ToUInt16($prefix,4) -ne 64 -or
        [BitConverter]::ToUInt16($prefix,12) -ne 0 -or $length -lt 102) {throw 'Expected SMB2 negotiate'}
    $body=Read-FrameBytes $Stream 84
    $n=[BitConverter]::ToUInt16($body,50)
    if ([BitConverter]::ToUInt16($body,48) -ne 36 -or !$n -or 100+2*$n -gt $length) {throw 'Invalid dialects'}
    $values=Read-FrameBytes $Stream (2*$n)
    $versions=for ($i=0;$i -lt $n;$i++) {'{0:X4}' -f [BitConverter]::ToUInt16($values,2*$i)}
    $security=[BitConverter]::ToUInt16($body,52)
    $caps=[BitConverter]::ToUInt32($body,56)
    "dialects=$($versions -join ',') signingRequired=$(($security -band 2) -ne 0) leasing=$(($caps -band 2) -ne 0)"
}
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this test without elevation'
}
if ($PolicyOnly) {
    if ($CheckNegotiate -or $Dialects) {throw 'PolicyOnly cannot initiate connections'}
    $policy=Get-SmbClientConfiguration
    $domain=(Get-CimInstance Win32_ComputerSystem -Property PartOfDomain).PartOfDomain
    $kdc=Get-Service -Name LocalKdc -ErrorAction SilentlyContinue
    $params=(Get-Command New-SmbMapping).Parameters
    $sign=$policy.RequireSecuritySignature
    $guest=$policy.EnableInsecureGuestLogons
    if ($null -eq $sign -or $null -eq $guest -or $null -eq $domain) {
        throw 'SMB policy incomplete'
    }
    [pscustomobject]@{
        RequireSigning=$sign
        InsecureGuestEnabled=$guest
        GuestExcludedByPolicy=($sign -or !$guest)
        SystemBlockNTLM=$policy.BlockNTLM
        ProbeBlockNTLM=$true
        DomainJoined=$domain
        LocalKdcStatus=if ($kdc) {$kdc.Status.ToString()} else {'Unknown'}
        MappingSupportsTcpPort=$params.ContainsKey('TcpPort')
        MappingSupportsBlockNTLM=$params.ContainsKey('BlockNTLM')
    }
    return
}
$listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
$listener.ExclusiveAddressUse=$true
$listener.Start()
try {
    $port=$listener.LocalEndpoint.Port
    $share='\\127.0.0.1\lkprobe'+[guid]::NewGuid().ToString('N')
    $info=[Diagnostics.ProcessStartInfo]::new('net.exe',"use $share /TRANSPORT:TCP /TCPPORT:$port /BLOCKNTLM")
    $info.UseShellExecute=$false
    $info.RedirectStandardInput=$true
    $process=[Diagnostics.Process]::Start($info)
    $process.StandardInput.Close()
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $count=0
    $negotiations=0
    while ($true) {
        if ($listener.Pending()) {
            $client=$listener.AcceptTcpClient()
            try {
                if ($Dialects) {
                    $client.ReceiveTimeout=2000
                    $client.SendTimeout=2000
                    Read-Negotiate $client.GetStream()
                    $negotiations++
                } elseif ($CheckNegotiate) {
                    $client.ReceiveTimeout=1500
                    $stream=$client.GetStream()
                    $prefix=[byte[]]::new(20)
                    $used=0
                    while ($used -lt $prefix.Length) {
                        $n=$stream.Read($prefix,$used,$prefix.Length-$used)
                        if (!$n) {break}
                        $used+=$n
                    }
                    if ($used -eq 20 -and $prefix[0] -eq 0 -and
                        $prefix[5] -eq 83 -and $prefix[6] -eq 77 -and $prefix[7] -eq 66) {
                        if ($prefix[4] -eq 254 -and [BitConverter]::ToUInt16($prefix,8) -eq 64 -and
                            [BitConverter]::ToUInt16($prefix,16) -eq 0) {
                            $negotiations++
                            "SMB2 NEGOTIATE"
                        } elseif ($prefix[4] -eq 255 -and $prefix[8] -eq 114) {
                            $negotiations++
                            "Multi-protocol NEGOTIATE"
                        }
                    }
                }
            } finally {$client.Dispose()}
            $count++
        }
        if ($process.HasExited -and !$listener.Pending()) {break}
        if ($clock.ElapsedMilliseconds -gt 30000) {
            $process.Kill()
            throw 'Timed out waiting for net use'
        }
        Start-Sleep -Milliseconds 10
    }
    "non-elevated loopback TCP connections=$count net_exit=$($process.ExitCode)"
    if ($process.ExitCode -eq 0) {throw 'Unexpected connection success without an SMB server'}
    if (($CheckNegotiate -or $Dialects) -and !$negotiations) {throw 'No SMB negotiate request observed'}
} finally {
    $listener.Stop()
    if ($process) {$process.Dispose()}
}
