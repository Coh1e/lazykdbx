# Called by the isolated ConPTY test only. All fields are synthetic.
param([ValidateSet('fzf','broot')][string]$Tool,[int]$Accept)
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=$OutputEncoding=[Text.UTF8Encoding]::new($false)
if (!$env:LK_TEST_ID) {throw 'Run selectors.ps1'}
$expectedId=if ($Accept -eq 2) {$env:LK_TEST_OTHER} else {$env:LK_TEST_ID}
$expectedValue=if ($Accept -eq 2) {'current-1-密'} else {'current-2-密'}
$exe='.\lazykdbx.exe'
if ($Tool -eq 'fzf') {
    $row=& $exe refs Store | & $env:LK_TEST_FZF --no-multi --delimiter='\t' --with-nth=2..
    if (!$Accept) {
        if ($row -or $LASTEXITCODE -ne 130) {throw 'fzf cancellation'}
    } elseif ($LASTEXITCODE -or $row -cnotmatch '^([0-9a-f]{32})\t' -or $Matches[1] -cne $expectedId) {
        throw 'fzf selection'
    } else { $id=$Matches[1] }
} else {
    $ref=& $env:LK_TEST_BR --conf "$PWD/minimal.hjson" Store
    if (!$Accept) {
        if ($ref -or $LASTEXITCODE) {throw 'broot cancellation'}
    } elseif ($LASTEXITCODE -or $ref -isnot [string] -or
        [IO.File]::ReadAllText($ref).Substring(4,32) -cne $expectedId) {throw 'broot selection'}
}
if (!$Accept) { 'CancelledRef'; exit 0 }
'PickedRef'
if ($Tool -eq 'fzf') { $value=& $exe get Store $id Password }
else { $value=& $exe open Store $ref Password }
if ($LASTEXITCODE -or $value -cne $expectedValue) {throw 'field mismatch'}
'VerifiedValue'
