# Select a duplicate by UUID. Only UUIDs and titles are sent to the external filter.
param([string[]]$Rows,[int]$Index)
$ErrorActionPreference='Stop'
$id=$Rows[$Index].Substring(0,32)
$filter=[Diagnostics.ProcessStartInfo]::new((Get-Command fzf.exe).Source)
$filter.UseShellExecute=$false
$filter.Environment.Remove('FZF_DEFAULT_OPTS') | Out-Null
$filter.Environment.Remove('FZF_DEFAULT_OPTS_FILE') | Out-Null
$filter.RedirectStandardInput=$filter.RedirectStandardOutput=$true
$filter.StandardInputEncoding=$filter.StandardOutputEncoding=[Text.UTF8Encoding]::new($false)
$filter.Arguments="--exact --filter=$id"
$selector=[Diagnostics.Process]::Start($filter)
try {
    $selector.StandardInput.WriteLine(($rows -join [char]10))
    $selector.StandardInput.Close()
    if (!$selector.WaitForExit(5000) -or $selector.ExitCode) {throw 'fzf failed'}
    $row=$selector.StandardOutput.ReadToEnd().TrimEnd()
    if ($row -cne $rows[$Index]) {throw 'fzf returned wrong entry'}
    $selected=$row.Split([char]9)[0]
} finally {
    if (!$selector.HasExited) {$selector.Kill()}
    $selector.Dispose()
}
$selected
