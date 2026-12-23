# Run in a fresh Windows PowerShell 5.1 process with -Launcher <unpacked>\OSMedic\Launch.ps1.
# No elevation needed. Stub every firewall mutation and bind only an ephemeral loopback socket.
param([Parameter(Mandatory=$true)][string]$Launcher)
$ErrorActionPreference='Stop'
. $Launcher -CheckOnly
$ruleName='OSMedic-test-'+[guid]::NewGuid().ToString('N')
$script:deleted=0
function Get-NetFirewallRule {
    [CmdletBinding()]param($Name,$PolicyStore)
    if ($Name -ne $ruleName -or $PolicyStore -ne 'PersistentStore') {throw 'unexpected lookup'}
    $script:fixture
}
function Get-NetFirewallPortFilter {process {$_}}
function Get-NetFirewallAddressFilter {process {$_}}
function Get-NetFirewallApplicationFilter {process {$_}}
function Remove-NetFirewallRule {
    [CmdletBinding()]param([Parameter(ValueFromPipeline)]$InputObject)
    process {
        if ($InputObject.Name -ne $ruleName) {throw 'unexpected removal'}
        $script:deleted++
    }
}
function Assert-Case($value,$message) {
    if (!$value) {throw $message}
    Write-Output "PASS $message"
}
function Test-Rejection([scriptblock]$action) {
    try {& $action |Out-Null} catch {return $true}
    return $false
}
$legacy=[pscustomobject]@{
    Name=$ruleName; DisplayName=$ruleName; Direction='Inbound'; Action='Allow'
    Enabled='True'; PolicyStoreSourceType='Local'; Profile='Any'; Description=''
    Program=$ssh; Protocol='TCP'; LocalPort='18766'; RemotePort='Any'
    LocalAddress=@('10.1.2.1'); RemoteAddress=@('10.1.2.2','10.1.2.3')
}
$script:fixture=$null
Clear-HostRule
Assert-Case ($script:deleted -eq 0) 'absent rule'
$script:fixture=$legacy
Clear-HostRule
Assert-Case ($script:deleted -eq 1) 'legacy owner and multiple peers'
foreach ($item in @{
    Direction='Outbound'; PolicyStoreSourceType='GroupPolicy'; Description='manually managed'
    Action='Block'; LocalPort='18765'; Protocol='UDP'; Program='not-ssh.exe'
    LocalAddress='Any'; RemoteAddress='10.1.2.0/24'; DisplayName='another product'
}.GetEnumerator()) {
    $script:fixture=$legacy.PSObject.Copy()
    $script:fixture.($item.Key)=$item.Value
    Assert-Case ((Test-Rejection { Clear-HostRule }) -and $script:deleted -eq 1) ("protect "+$item.Key)
}
$script:fixture=$legacy.PSObject.Copy()
$script:fixture.Description='OSMedic host '+[guid]::NewGuid().ToString('N')
Clear-HostRule ('OSMedic host '+[guid]::NewGuid().ToString('N'))
Assert-Case ($script:deleted -eq 1) 'late cleanup from another run'
Clear-HostRule $script:fixture.Description
Assert-Case ($script:deleted -eq 2) 'own rule cleanup'
$lock=Enter-HostSession
try { Assert-Case (Test-Rejection { Enter-HostSession }) 'concurrent host' }
finally {$lock.Dispose()}
$retry=Enter-HostSession
$retry.Dispose()
Assert-Case ($null -ne $retry) 'restart after lock release'
$listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
$listener.Start()
try {
    $busy=$listener.LocalEndpoint.Port
    Assert-Case (Test-Rejection { Assert-FreePorts @($busy) }) 'occupied port'
} finally {$listener.Stop()}
Assert-FreePorts @($busy)
Assert-Case $true 'port released'
