function Test-SourcePins($tree,[bool]$Held) {
    $root=Join-Path $work.FullName "$tree/.lazykdbx"
    $head=Join-Path $root 'HEAD'
    $id=[IO.File]::ReadAllText($head).Trim()
    $manifest=Join-Path $root "snapshots/$id"
    $records=[IO.File]::ReadAllLines($manifest)
    $paths=@($head,$manifest)
    foreach ($record in $records[1..($records.Count-1)]) {
        $paths+=Join-Path $root "objects/$record"
    }
    foreach ($path in $paths) {
        try {
            $stream=[IO.File]::Open($path,'Open','Write','ReadWrite')
            $stream.Dispose()
            if ($Held) {throw "Source write permitted during sync in $([IO.Path]::GetFileName([IO.Path]::GetDirectoryName($path)))"}
        } catch [IO.IOException] {
            if (!$Held -or ($_.Exception.HResult -band 65535) -ne 32) {throw}
        }
    }
}
