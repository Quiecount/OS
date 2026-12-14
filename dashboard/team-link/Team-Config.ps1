# Loaded by both launchers. Read data only, never dot-source a local config.
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -eq 'Desktop') {
    $env:PSModulePath = "$PSHOME\Modules;$env:ProgramFiles\WindowsPowerShell\Modules"
}
$file = Join-Path $PSScriptRoot 'team.local.json'
if (!(Test-Path -LiteralPath $file -PathType Leaf)) {
    throw 'Copy team.example.json to team.local.json and fill in sshAlias and repo.'
}
$cfg = Get-Content -Raw -LiteralPath $file -Encoding UTF8 | ConvertFrom-Json
foreach ($key in $cfg.PSObject.Properties.Name) {
    if ($key -notin @('sshAlias','repo','stateDir','rpmPath','panelPort','agentPort')) {
        throw "Unknown config field: $key"
    }
}
$target = [string]$cfg.sshAlias
$repo = ([string]$cfg.repo).TrimEnd('/')
$state = if ($cfg.stateDir) { ([string]$cfg.stateDir).TrimEnd('/') } else { "$repo/output/team-link" }
$rpmPath = if ($cfg.rpmPath) { [string]$cfg.rpmPath } else { 'auto' }
# These arguments are also used in the remote shell command.
if ($target -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9._-]*\z') {throw 'Use a valid SSH config alias.'}
$paths = @($repo,$state)
if ($rpmPath -cne 'auto') { $paths += $rpmPath }
foreach ($path in $paths) {
    if ($path -cnotmatch '\A(?:/(?!\.{1,2}(?:/|$))[A-Za-z0-9_.+-]+)+\z') {
        throw 'Use absolute Linux paths without spaces, . or .. components.'
    }
}
function Get-TeamPort($value, $default) {
    if ($null -eq $value) {return $default}
    if ([string]$value -notmatch '\A[0-9]{4,5}\z' -or [int]$value -lt 1024 -or [int]$value -gt 65535) {
        throw 'Ports must be integers between 1024 and 65535.'
    }
    return [int]$value
}
$panelPort = Get-TeamPort $cfg.panelPort 18765
$agentPort = Get-TeamPort $cfg.agentPort 18766
if ($panelPort -eq $agentPort) {throw 'Use different panel and collector ports.'}
$panel = "http://127.0.0.1:$panelPort"
$panelForward = "127.0.0.1:${panelPort}:127.0.0.1:$panelPort"
$dashboard = "dashboard --port $panelPort --state-dir $state/devices"
function Get-TeamCenter($listeners) {
    $local = @($listeners | Where-Object { $_.LocalPort -eq $panelPort })
    if (!$local.Count) {return}
    if ($local.Count -eq 1 -and $local[0].LocalAddress -eq '127.0.0.1') {
        $proc = Get-Process -Id $local[0].OwningProcess
        $cmd = (Get-CimInstance Win32_Process -Filter "ProcessId=$($proc.Id)").CommandLine
        if ($proc.ProcessName -eq 'ssh' -and $cmd -and $cmd.Contains("$panelForward $target ") -and
            $cmd.Contains("cd $repo && ") -and $cmd.Contains("$dashboard --agent-host 127.0.0.1 --agent-port $agentPort ")) {
            return $proc
        }
    }
    throw "Port $panelPort does not belong to this configured local center."
}
