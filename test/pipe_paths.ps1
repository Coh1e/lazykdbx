# Only use a public marker. No passwords, file associations or persistent server.
param([switch]$Direct,[switch]$Unlocked)
$ErrorActionPreference = 'Stop'
function Invoke-PipeReadTest([string] $Program, [string[]] $Parameters) {
    $server = [Diagnostics.ProcessStartInfo]::new()
    $server.FileName = Join-Path $PSScriptRoot '../build/probes/windows_channels.exe'
    $server.Arguments = if ($Unlocked) {'--unlocked'} elseif ($Direct) {'--direct'} else {'--serve-path'}
    $server.CreateNoWindow = $true
    $server.UseShellExecute = $false
    $server.RedirectStandardOutput = $true
    $process = [Diagnostics.Process]::Start($server)
    $client = $null
    try {
        $pipe = $process.StandardOutput.ReadLine()
        if ($pipe -ne "\\.\pipe\lazykdbx-synthetic-$($process.Id)-5") {
            throw 'unexpected synthetic pipe name'
        }
        $start = [Diagnostics.ProcessStartInfo]::new()
        $start.FileName = (Get-Command $Program -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
        $start.CreateNoWindow = $true
        $start.UseShellExecute = $false
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        foreach ($part in $Parameters) { $start.ArgumentList.Add($part.Replace('{pipe}', $pipe)) }
        $client = [Diagnostics.Process]::Start($start)
        $output = $client.StandardOutput.ReadToEndAsync()
        $errorText = $client.StandardError.ReadToEndAsync()
        if (!$client.WaitForExit(6000)) { throw "Timeout in $Program" }
        if (!$process.WaitForExit(6500)) { throw 'Probe did not stop' }
        if ($process.ExitCode -ne 0) { throw 'Probe failed' }
        [pscustomobject]@{
            Reader = $Program
            ExitCode = $client.ExitCode
            Bytes = $output.Result.Length
            ExactMarker = ($output.Result.Trim() -ceq 'lazykdbx-test-only')
            Server = $process.StandardOutput.ReadToEnd().Trim()
            ErrorOutput = [bool]$errorText.Result
        }
    } finally {
        foreach ($p in @($client,$process)) {
            if ($null -ne $p) {
                if (!$p.HasExited) { $p.Kill() }
                $p.Dispose()
            }
        }
    }
}

Invoke-PipeReadTest 'powershell.exe' @('-NoProfile','-NonInteractive','-Command',
    '$ErrorActionPreference="Stop"; Get-Content -LiteralPath ''{pipe}'' -Raw')
Invoke-PipeReadTest 'cmd.exe' @('/d','/c','type','{pipe}')
if (Get-Command cat.exe -ErrorAction SilentlyContinue) {
    Invoke-PipeReadTest 'cat.exe' @('{pipe}')
}
if (Get-Command bat.exe -ErrorAction SilentlyContinue) {
    Invoke-PipeReadTest 'bat.exe' @('--no-config','--paging=never','--plain','--color=never','{pipe}')
}
