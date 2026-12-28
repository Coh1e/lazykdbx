param([switch]$Pool,[switch]$Selectors,[switch]$Gate,[switch]$Deny)
$ErrorActionPreference='Stop'
if ($Deny) {$Gate=$true}
$mode=if ($Deny) {'--deny'} elseif ($Gate) {'--gate'} elseif ($Pool) {'--pool'} else {'--serve'}
Push-Location "$PSScriptRoot/../build/probes"
try {
    $tools='type','node','Get-Content','redirect','findstr','bat','rg','rg-raw','dotnet','open-only'
    if ($Gate) {$tools='node','dotnet','bat','rg','redirect','open-only'}
    if ($Selectors) {
        $tools='broot','fzf'
        $root=New-Item -ItemType Directory -Path ([guid]::NewGuid().ToString('N'))
        $names=New-Item -ItemType Directory -Path "$root/Names"
        $group=New-Item -ItemType Directory -Path "$names/示例 分组"
        $entry=New-Item -ItemType File -Path "$group/control"
        $null=New-Item -ItemType File -Path "$group/other"
        '{}'|Set-Content "$root/conf.hjson"
        $br=Resolve-Path ../tools/x86_64-pc-windows-gnu/broot.exe
        $original=@{}
        foreach ($key in 'XDG_CONFIG_HOME','XDG_CACHE_HOME','XDG_DATA_HOME','HOME','USERPROFILE','APPDATA','LOCALAPPDATA') {
            $original[$key]=[Environment]::GetEnvironmentVariable($key,'Process')
            [Environment]::SetEnvironmentVariable($key,$root.FullName,'Process')
        }
    }
    foreach ($tool in $tools) {
        if ($Selectors) {
            $pick=if ($tool -eq 'broot') {
                & $br --conf "$root/conf.hjson" --cmd 'control;:pp' $names.FullName 2>$null
            } else {
                Get-ChildItem $names -File -Recurse | ForEach-Object {$_.FullName} | fzf --no-multi --filter=control
            }
            if ($LASTEXITCODE -or $pick -isnot [string] -or [IO.Path]::GetFullPath($pick) -cne $entry.FullName) {throw "$tool selection"}
        }
        $info=[Diagnostics.ProcessStartInfo]::new((Resolve-Path ./junction.exe).Path,$mode)
        $info.WorkingDirectory=$PWD.Path
        $info.UseShellExecute=$false
        $info.RedirectStandardOutput=$true
        $probe=[Diagnostics.Process]::Start($info)
        try {
            do {
                $line=$probe.StandardOutput.ReadLine()
                if ($null -eq $line) {throw 'Probe failed before ready'}
            } until ($line -cmatch '^ready=(lk-junction-[0-9]+-[0-9]+)\\control$')
            $folder=$Matches[1]
            $path=".\$folder\control"
            $output=switch ($tool) {
                'type' {cmd.exe /d /c type $path 2>$null}
                'redirect' {cmd.exe /d /c "findstr.exe public <$path" 2>$null}
                'findstr' {findstr.exe public $path 2>$null}
                'bat' {bat --no-config --paging=never --style=plain --color=never $path 2>$null}
                'rg' {rg --no-config --no-mmap --color=never public $path 2>$null}
                'rg-raw' {rg --no-config --no-mmap --encoding none --color=never public $path 2>$null}
                {$_ -in 'broot','fzf'} {
                    $target=Join-Path $folder ([IO.Path]::GetFileName($pick))
                    bat --no-config --paging=never --style=plain --color=never $target 2>$null
                }
                'dotnet' {pwsh -NoProfile -NonInteractive -Command "[IO.File]::ReadAllText('$path')" 2>$null}
                'open-only' {node -e "const fs=require('fs');fs.closeSync(fs.openSync(process.argv[1],'r'))" $path 2>$null}
                'node' {node -e "process.stdout.write(require('fs').readFileSync(process.argv[1]))" $path 2>$null}
                'Get-Content' {pwsh -NoProfile -NonInteractive -Command "Get-Content -LiteralPath '$path' -Raw" 2>$null}
            }
            $code=$LASTEXITCODE
            if (!$probe.WaitForExit(8000)) {throw 'Probe did not finish'}
            if ($probe.ExitCode -notin 0,1 -or (Get-Item -LiteralPath $folder -Force -ErrorAction SilentlyContinue)) {
                throw 'Probe setup or cleanup failed'
            }
            $expected=if ($Gate) {'"public-marker"'} else {'public-marker'}
            $match=$output -is [string] -and $output -ceq $expected
            $report=$probe.StandardOutput.ReadToEnd().Trim()
            $prompted=$report.StartsWith('prompt')
            "$tool exit=$code match=$match quoteOnly=$($output -ceq '"') $report"
            if ($Gate) {
                if ($tool -eq 'open-only') {
                    if ($prompted -or $report -notmatch '^bytes=0 ') {throw 'Prompt on open'}
                } elseif (!$prompted) {throw "No prompt for $tool"}
                elseif ($Deny) {
                    if ($report -notmatch '\bbytes=1 ' -or "$output".Contains('public')) {throw 'Body after rejection'}
                } elseif (!$match -or $code) {throw "Incomplete JSON from $tool"}
            }
            if ($match -and $probe.ExitCode) {throw 'Unexpected marker'}
            if ($Selectors -and !$Deny -and (!$match -or $code)) {throw "$tool marker mismatch"}
        } finally {$probe.Dispose()}
    }
} finally {
    if ($Selectors -and $original) {
        foreach ($key in $original.Keys) {[Environment]::SetEnvironmentVariable($key,$original[$key],'Process')}
    }
    Pop-Location
}
