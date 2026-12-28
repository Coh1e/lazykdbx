# Only generated public references. No password, browser, or personal Shell settings.
$ErrorActionPreference='Stop'
cmake --build "$PSScriptRoot/../build/cli" --target store_crash lazykdbx
if ($LASTEXITCODE) {throw 'Build failed'}
$root=New-Item -ItemType Directory -Path "$PSScriptRoot/../build/link-stage-$([guid]::NewGuid().ToString('N'))"
$fixture=Get-ChildItem "$PSScriptRoot/../build" -Directory | Where-Object {
    $_.Name -match '^[a-f0-9]{32}$' -and (Test-Path "$_/AES.kdbx") -and (Test-Path "$_/ID.kdbx")
} | Select-Object -First 1
if (!$fixture) {throw 'Run reader.ps1 first'}
Copy-Item "$fixture/AES.kdbx" "$root/sample.kdbx"
$names=New-Item -ItemType Directory -Path "$root/Names"
$group=New-Item -ItemType Directory -Path "$names/Group"
foreach ($id in 1,2) {
    [IO.File]::WriteAllText("$group/$id.lkref","LK1 "+$id.ToString('x32')+ [char]10)
}
foreach ($location in $false,$true) {
    foreach ($action in 'kill','fail','race','extra','source') {
        if ($location -and $action -eq 'source') {continue}
        $case=New-Item -ItemType Directory -Path "$root/$location-$action"
        $target=if ($location) {"$case/Place"} else {"$case/Links"}
        $info=[Diagnostics.ProcessStartInfo]::new("$PSScriptRoot/../build/cli/store_crash.exe")
        $info.WorkingDirectory=$case.FullName
        $info.Arguments='links-auto ../sample.kdbx ../Names Password Links Place'
        $info.UseShellExecute=$false
        $info.RedirectStandardInput=$info.RedirectStandardError=$true
        if ($location) {$info.Environment['LK_TEST_LOCATION']='1'}
        $p=[Diagnostics.Process]::Start($info)
        try {
            $line=$p.StandardError.ReadLineAsync()
            if (!$line.Wait(5000) -or $line.Result -cne 'Link flushed') {throw 'Missing stage'}
            if (Test-Path -LiteralPath $target) {throw 'Incomplete tree visible'}
            if ($location -and @(Get-ChildItem "$case/Links/Group" -Filter '*.lnk').Count -ne 2) {throw 'Missing entries'}
            $stages=@(Get-ChildItem $case -Force -Directory -Filter '.lk-part-*')
            if ($stages.Count -ne 1) {throw 'Expected one staging directory'}
            $files=@(Get-ChildItem $stages[0].FullName -Recurse -File -Filter '*.lnk')
            if ($files.Count -ne 1) {throw 'Expected first shortcut only'}
            try {
                $stream=[IO.File]::Open($files[0].FullName,'Open','Write','ReadWrite')
                $stream.Dispose()
                throw 'Staged file accepted a competing writer'
            } catch [IO.IOException] {if (($_.Exception.HResult -band 65535) -ne 32) {throw}}
            if (!$location) {
                try {
                    [IO.Directory]::Move($files[0].DirectoryName,"$case/moved")
                    throw 'Staged folder could be moved'
                } catch [IO.IOException],[UnauthorizedAccessException] {
                    if (($_.Exception.HResult -band 65535) -notin 5,32) {throw}
                }
            }
            if ($action -eq 'kill') {$p.Kill()}
            elseif ($action -eq 'extra') {
                $extra=Join-Path $files[0].DirectoryName 'extra.txt'
                [IO.File]::WriteAllText($extra,'extra')
                $p.StandardInput.WriteLine('Y')
            }
            elseif ($action -eq 'source') {
                [IO.File]::Copy("$group/2.lkref","$group/1.lkref",$true)
                $p.StandardInput.WriteLine('Y')
            }
            elseif ($action -eq 'race') {
                $null=New-Item -ItemType Directory -Path $target
                [IO.File]::WriteAllText("$target/keep",'untouched')
                $p.StandardInput.WriteLine('Y')
            } else {$p.StandardInput.WriteLine('N')}
            $expected=if ($action -eq 'source') {8} else {6}
            if (!$p.WaitForExit(5000) -or ($action -ne 'kill' -and $p.ExitCode -ne $expected)) {throw "Unexpected exit $action $($p.ExitCode)"}
            if ($action -eq 'extra' -and [IO.File]::ReadAllText($extra) -cne 'extra') {throw 'Extra file removed'}
            if ($action -eq 'source') {[IO.File]::WriteAllText("$group/1.lkref","LK1 "+(1).ToString('x32')+[char]10)}
            if ($action -eq 'race') {
                if ([IO.File]::ReadAllText("$target/keep") -cne 'untouched' -or
                    @(Get-ChildItem -LiteralPath $target -Force).Count -ne 1) {throw 'Changed competing directory'}
            } else {
                if (Test-Path -LiteralPath $target) {throw 'Partial result'}
                $retry=if ($location) {"$case/Retry"} else {"$case/Links"}
                & "$PSScriptRoot/../build/cli/lazykdbx.exe" links-auto "$root/sample.kdbx" $names.FullName Password $retry "$case/Place"
                if ($LASTEXITCODE -or !(Test-Path "$case/Place/target.lnk") -or
                    @(Get-ChildItem "$retry/Group" -Filter '*.lnk').Count -ne 2) {throw 'Retry failed'}
            }
            "PASS location=$location action=$action"
        } finally {
            if (!$p.HasExited) {$p.Kill()}
            $p.Dispose()
        }
    }
}
