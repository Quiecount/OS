param([switch]$CheckOnly)
. "$PSScriptRoot\Team-Config.ps1"
$listeners = @(Get-NetTCPConnection -State Listen)
if ($listeners.LocalPort -contains $agentPort) {throw 'End the teammate connection first with Ctrl+C in the team window.'}
$proc = Get-TeamCenter $listeners
if (!$proc) {Write-Host 'Local center already stopped.'; return}
Write-Host "Local center tunnel PID $($proc.Id)"
if ($CheckOnly) {return}
if ((Read-Host 'After all captures finish, stop the local center? [Y/N]') -eq 'Y') {
    Stop-Process -InputObject $proc
}
