param([switch]$CheckOnly, [switch]$CenterOnly)
. "$PSScriptRoot\Team-Config.ps1"
$ssh = "$env:WINDIR\System32\OpenSSH\ssh.exe"
$scp = "$env:WINDIR\System32\OpenSSH\scp.exe"
$sshOpts = @('-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=8','-o','ServerAliveInterval=20','-o','ServerAliveCountMax=3')
function Test-PrivateIPv4([string]$ip) {
    $parsed = $null
    return [Net.IPAddress]::TryParse($ip,[ref]$parsed) -and $parsed.ToString() -eq $ip -and $ip -match '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)'
}
function Get-TeamPeers([string]$addresses, [string[]]$own) {
    # Accept comma, full-width comma, semicolon and whitespace. Never widen to a subnet.
    $values = @($addresses.Trim() -split '[,;\s\uFF0C\uFF1B]+' | Where-Object { $_ } | Sort-Object -Unique)
    if (!$values.Count) {throw 'Provide at least one teammate IPv4.'}
    foreach ($value in $values) {
        if (!(Test-PrivateIPv4 $value) -or $value -in $own) {
            throw "Invalid teammate IPv4: $value. Use individual private addresses, excluding this PC."
        }
    }
    return $values
}
if ($CheckOnly) {
    $testPeers = @(Get-TeamPeers "10.0.0.2, 10.0.0.3$([char]0xff0c)10.0.0.2" @('10.0.0.1'))
    if (($testPeers -join ',') -ne '10.0.0.2,10.0.0.3') {throw 'Invalid peer list'}
    foreach ($invalid in @('', '*', '10.0.0.1', '10.0.0.2,10.0.0.0/24', '10.0.0.2,8.8.8.8')) {
        try { Get-TeamPeers $invalid @('10.0.0.1') | Out-Null } catch { continue }
        throw "Unexpected peer accepted: $invalid"
    }
    if (!(Test-PrivateIPv4 '10.0.0.1') -or (Test-PrivateIPv4 '0.0.0.0') -or (Test-PrivateIPv4 '10.0.0.999')) {throw 'Invalid address validation'}
    Write-Host "SSH $target, repository $repo, state $state, panel $panel, agent $agentPort"
    Write-Output 'Offline checks OK. No network or firewall changes.'
    return
}
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (!$CenterOnly -and !$me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {throw 'Right click Start-Team.cmd and choose Run as administrator.'}
$ips = @(Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq 'Up' } | ForEach-Object { $_.IPv4Address.IPAddress } | Where-Object {Test-PrivateIPv4 $_})
if ($ips.Count -eq 0) {throw 'No private LAN IP. Connect both laptops to the same trusted LAN.'}
$ip = $ips[0]
if (!$CenterOnly) {
    Write-Host "Available addresses: $($ips -join ', ')"
    $selected = (Read-Host "Your LAN IPv4 [Enter = $ip]").Trim()
    if ($selected) { $ip = $selected }
    if ($ip -notin $ips) {throw 'Select your own LAN IPv4 from the list.'}
}
Write-Host "Your Windows LAN IP: $ip"
$listeners = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue)
$reuse = Get-TeamCenter $listeners
if ($reuse) {
    $info = Invoke-RestMethod -Uri "$panel/api/devices" -TimeoutSec 5
    if ($info.agent_address -ne "https://${ip}:$agentPort") {throw 'Panel port is busy or LAN IP has changed. Stop the old center first.'}
}
if (!$CenterOnly) {
    $sources = Read-Host 'Teammate IPv4 list, comma separated (Windows for NAT, VM for bridged)'
    [string[]]$peers = @(Get-TeamPeers $sources $ips)
    if ($listeners.LocalPort -contains $agentPort) {throw "Port $agentPort is busy."}
}
$certDir = "$state/issued/$ip"
$cert = Join-Path $PSScriptRoot 'team-ca.crt'
$pin = 'new'
if (Test-Path -LiteralPath $cert) {
    $pin = (Get-FileHash -LiteralPath $cert).Hash.ToLowerInvariant()
}
$archive = Join-Path $PSScriptRoot 'OSMedic-Team.zip'
if ($pin -eq 'new' -and (Test-Path -LiteralPath $archive)) {throw 'Restore team-ca.crt before updating this kit.'}
$result = & $ssh @sshOpts $target "cd $repo && bash dashboard/team-link/prepare.sh $ip $state $pin $rpmPath"
if ($LASTEXITCODE -ne 0) {throw 'Check SSH, repository, agent RPM and team CA.'}
$expected = @($result)[-1]
if ($expected -notmatch '^[a-f0-9]{64}$') {throw 'Missing ZIP checksum.'}
if ($pin -eq 'new') {
    & $scp @sshOpts "${target}:$state/authority/ca.crt" "$cert"
    if ($LASTEXITCODE -ne 0) {throw 'Could not retrieve public CA.'}
}
if (!(Test-Path -LiteralPath $archive) -or (Get-FileHash -LiteralPath $archive).Hash -ne $expected) {
    & $scp @sshOpts "${target}:$state/OSMedic-Team.zip" "$archive.part"
    if ($LASTEXITCODE -ne 0 -or (Get-FileHash -LiteralPath "$archive.part").Hash -ne $expected) {
        throw 'ZIP download failed or checksum mismatch.'
    }
    Move-Item -LiteralPath "$archive.part" -Destination $archive -Force
}
Write-Host "Share only $archive"
Write-Host "SHA256 $expected"
$serve = "cd $repo && umask 077 && exec python3 -B -u -m $dashboard --agent-host 127.0.0.1 --agent-port $agentPort " +
    "--agent-address https://${ip}:$agentPort --agent-cert $certDir/center.crt --agent-key $certDir/center.key"
$agentForward = "${ip}:${agentPort}:127.0.0.1:$agentPort"
if ($CenterOnly) {
    if ($reuse) {return}
    Write-Host "Local center only: $panel/#devices"
    & $ssh @sshOpts -tt -o ExitOnForwardFailure=yes -L $panelForward $target $serve
    exit $LASTEXITCODE
}
$rule = "OSMedic-Team-Group-$agentPort"
Write-Host "Allow $($peers.Count) source(s) to reach $ip port ${agentPort}: $($peers -join ', ')"
if ((Read-Host 'Start test? [Y/N]') -ne 'Y') {return}
$previous = Get-NetFirewallRule -Name "OSMedic-Team-*-$agentPort" -ErrorAction SilentlyContinue
if ($previous) {throw "Check existing rules before forwarding: $($previous.Name -join ', ')"}
$created = $null
try {
    $created = New-NetFirewallRule -Name $rule -DisplayName $rule -Direction Inbound -Action Allow -LocalAddress $ip -RemoteAddress $peers -Program $ssh -Protocol TCP -LocalPort $agentPort -Profile Any
    Write-Host "After the dashboard starts, visit $panel/#devices"
    Write-Host 'Keep this terminal open. Ctrl+C ends this test.'
    if ($reuse) {
        & $ssh @sshOpts -N -o ExitOnForwardFailure=yes -L $agentForward $target
    } else {
        & $ssh @sshOpts -tt -o ExitOnForwardFailure=yes -L $panelForward -L $agentForward $target $serve
    }
    if ($LASTEXITCODE -ne 0) {throw 'Center session ended. Check SSH or center logs.'}
} finally {
    if ($created) { $created | Remove-NetFirewallRule -ErrorAction SilentlyContinue }
    Write-Host "Stopped forwarding. Check rule $rule if the process was interrupted."
}
