param([switch]$HostMode,[switch]$CheckOnly,[switch]$Inspect,[switch]$Uninstall)
$ErrorActionPreference='Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$env:PSModulePath="$PSHOME\Modules;$env:ProgramFiles\WindowsPowerShell\Modules"
$ssh="$env:WINDIR\System32\OpenSSH\ssh.exe"
$scp="$env:WINDIR\System32\OpenSSH\scp.exe"
$rpm=Join-Path $PSScriptRoot 'osmedic-unified-1.0.6-1.x86_64.rpm'
$hash=(Get-FileHash -LiteralPath $rpm -Algorithm SHA256).Hash.ToLowerInvariant()
if ($hash -ne (Get-Content -LiteralPath "$PSScriptRoot\runtime.sha256" -Raw).Trim()) { throw '安装包校验失败，请重新解压。' }
$store=Join-Path $env:LOCALAPPDATA 'OSMedic\Launcher'
$publicCA=Join-Path $PSScriptRoot 'team-ca.crt'
$ruleName='OSMedic-Unified-18766'
function Get-ProfileFile($role) { Join-Path $store "$role.json" }
function Test-LanAddress([string]$value) {
    $parsed=$null
    return [Net.IPAddress]::TryParse($value,[ref]$parsed) -and $parsed.ToString() -eq $value -and $value -match '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)'
}
# 进程退出时系统会关闭句柄。双击启动时，只有第一个主机可以管理规则。
function Enter-HostSession {
    $created=$false
    $guard=[Threading.Mutex]::new($false,"Global\$ruleName",[ref]$created)
    if ($created) {return $guard}
    $guard.Dispose()
    throw '已有 OSMedic 主机正在启动或运行，请先检查原窗口。'
}
function Assert-FreePorts([int[]]$ports) {
    $tcp=[Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
    foreach ($endpoint in $tcp.GetActiveTcpListeners()) {
        if ($endpoint.Port -in $ports) {
            throw "端口 $($endpoint.Port) 已被占用。请检查原启动窗口或 SSH 转发。"
        }
    }
}
function Test-HostRule($rule) {
    # 旧版没有 Description。只有名称、程序、端口和受限地址都匹配时才接管。
    if ($rule.Name -ne $ruleName -or $rule.DisplayName -ne $ruleName -or
        $rule.PolicyStoreSourceType -ne 'Local' -or $rule.Group -or
        $rule.Direction -ne 'Inbound' -or $rule.Action -ne 'Allow' -or
        $rule.Profile -ne 'Any' -or $rule.Enabled -ne 'True' -or
        ($rule.Description -and $rule.Description -cnotmatch '\AOSMedic host [0-9a-f]{32}\z')) {return $false}
    $app=$rule | Get-NetFirewallApplicationFilter
    $port=$rule | Get-NetFirewallPortFilter
    $addr=$rule | Get-NetFirewallAddressFilter
    if ($app.Program -ne $ssh -or $app.Package -or $port.Protocol -ne 'TCP' -or
        ($port.LocalPort -join ',') -ne '18766' -or ($port.RemotePort -join ',') -ne 'Any' -or
        !(Test-LanAddress ($addr.LocalAddress -join ',')) -or !$addr.RemoteAddress) {return $false}
    foreach ($peer in $addr.RemoteAddress) {
        if (!(Test-LanAddress $peer)) {return $false}
    }
    return $true
}
function Clear-HostRule([string]$owner) {
    try {
        $old=Get-NetFirewallRule -PolicyStore PersistentStore -Name $ruleName -ErrorAction Stop
    } catch {
        if ($_.FullyQualifiedErrorId -like 'CmdletizationQuery_NotFound_InstanceID,*') {return}
        throw
    }
    if (!$old -or ($owner -and $old.Description -cne $owner)) {return}
    if (!(Test-HostRule $old)) {throw "同名防火墙规则 $ruleName 与 OSMedic 配置不符，已保留。请由管理员核对。"}
    $old | Remove-NetFirewallRule -ErrorAction Stop
    if (!$owner) {Write-Host "已清理上次退出遗留的防火墙规则 $ruleName。"}
}
function Test-Profile($cfg) {
    if ($cfg.target -cnotmatch '\A([A-Za-z0-9_][A-Za-z0-9_.-]*@)?[A-Za-z0-9][A-Za-z0-9_.-]*\z') {throw '请填写 SSH 别名或 用户名@虚拟机IP。'}
    if ($cfg.alias -and $cfg.alias -notmatch '\A[a-z0-9][a-z0-9_.-]*\z') {throw 'SSH 主机别名格式错误。'}
    if ($cfg.key -and (!(Test-Path -LiteralPath $cfg.key -PathType Leaf) -or $cfg.key -match '"')) {throw 'SSH 私钥路径无效。'}
    if ($cfg.ip -and !(Test-LanAddress $cfg.ip)) {throw '请填写主机 Windows 的局域网 IPv4。'}
    if ($cfg.role -eq 'host') {
        if (!$cfg.ip) {throw '请填写主机 Windows 的局域网 IPv4。'}
        if ($cfg.state -and $cfg.state -notmatch '\A(?:/(?!\.{1,2}(?:/|$))[a-z0-9_.+-]+)+\z') {throw '原 stateDir 应为 Linux 绝对路径，不包含空格或 ..。'}
        foreach ($peer in $cfg.peers) {
            if (!(Test-LanAddress $peer) -or $peer -eq $cfg.ip) {throw "无效的队友地址 $peer"}
        }
    } elseif ($cfg.role -ne 'client') { throw '身份无效。' }
}
if ($CheckOnly) {
    Test-Profile ([pscustomobject]@{role='client';target='user@192.168.1.10'})
    Test-Profile ([pscustomobject]@{role='host';target='my-vm';ip='10.0.0.1';peers=@('10.0.0.2');state='/home/user/data'})
    if ((Test-LanAddress '*') -or (Test-LanAddress '10.0.0.1/24')) {throw '地址验证失败'}
    'OK'; return
}
function Show-Setup {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [Windows.Forms.Application]::EnableVisualStyles()
    $form=New-Object Windows.Forms.Form
    $form.Text='OSMedic 1.0.6   /   多设备诊断'
    $form.ClientSize=[Drawing.Size]::new(610,565)
    $form.BackColor=[Drawing.ColorTranslator]::FromHtml('#F2F6F3')
    $form.ForeColor=[Drawing.ColorTranslator]::FromHtml('#193B32')
    $form.Font=[Drawing.Font]::new('Microsoft YaHei UI',10)
    $form.StartPosition='CenterScreen'
    $form.FormBorderStyle='FixedDialog'
    $form.MaximizeBox=$false
    function Add-Field($type,$label,$x,$y,$w,$h) {
        $control=New-Object "Windows.Forms.$type"
        $control.Text=$label
        $control.SetBounds($x,$y,$w,$h)
        $form.Controls.Add($control)
        return $control
    }
    $title=Add-Field Label 'OSMedic   系统诊断' 28 20 530 40
    $title.Font=[Drawing.Font]::new('Microsoft YaHei UI',17,[Drawing.FontStyle]::Bold)
    $a=Add-Field RadioButton '主机端    管理设备与采集' 30 72 270 32
    $b=Add-Field RadioButton '接入端    本机诊断与问答' 316 72 260 32
    $fields=@{}
    $labels=@{}
    $y=122
    foreach ($pair in @('target|本机虚拟机 SSH','key|私钥路径（可选）','alias|HostKeyAlias（可选）','ip|主机 Windows IP','peers|允许的队友 IP','state|原中心 stateDir')) {
        $id,$caption=$pair.Split('|')
        $labels[$id]=Add-Field Label $caption 30 ($y+3) 172 30
        $fields[$id]=Add-Field TextBox '' 204 $y 370 30
        $y+=44
    }
    $browse=Add-Field Button '选择' 505 164 70 30
    $fields.key.Width=292
    $browse.Add_Click({
        $dialog=New-Object Windows.Forms.OpenFileDialog
        if ($dialog.ShowDialog() -eq 'OK') {$fields.key.Text=$dialog.FileName}
    })
    $ai=Add-Field CheckBox '在虚拟机终端配置或更新 GLM 密钥' 30 385 550 32
    $hint=Add-Field Label '' 30 425 550 70
    $go=Add-Field Button '保存并启动' 30 500 545 43
    if ($Uninstall) {$go.Text='卸载所选虚拟机上的统一程序（保留数据）'}
    $go.FlatStyle='Flat'
    $go.BackColor=$form.ForeColor
    $go.ForeColor=[Drawing.Color]::White
    $form.AcceptButton=$go
    function Set-RoleFields {
        $isHost=$a.Checked
        $role=if ($isHost) {'host'} else {'client'}
        foreach ($name in $fields.Keys) {
            $fields[$name].Text=''
            $labels[$name].Visible=$fields[$name].Visible=($isHost -or $name -notin @('peers','state'))
        }
        $ai.Visible=$isHost
        $hint.Text=if ($isHost) {'队友 IP 用逗号分隔，留空仅限本机。迁移时填写原 stateDir，新建留空。主机模式需 Windows 管理员权限。'} else {'SSH 填 用户名@虚拟机IP 或 SSH 别名。已接入过可留空主机 IP。首次接入请把主机提供的 team-ca.crt 放在启动器同目录。'}
        $file=Get-ProfileFile $role
        if (Test-Path -LiteralPath $file) {
            $saved=Get-Content -LiteralPath $file -Encoding UTF8 -Raw | ConvertFrom-Json
            foreach ($name in $fields.Keys) { $fields[$name].Text=($saved.$name -join ', ') }
        }
    }
    $a.Add_CheckedChanged({if ($a.Checked) {Set-RoleFields}})
    $b.Add_CheckedChanged({if ($b.Checked) {Set-RoleFields}})
    $b.Checked=$true
    if (Test-Path -LiteralPath "$store\last-host") {$a.Checked=$true}
    $go.Add_Click({
        try {
            $profileData=[ordered]@{role=$(if ($a.Checked) {'host'} else {'client'})}
            foreach ($name in $fields.Keys) { $profileData[$name]=$fields[$name].Text.Trim() }
            $profileData.peers=@($profileData.peers -split '[,，;；\s]+' | Where-Object {$_} | Sort-Object -Unique)
            $profileData.configureAI=$a.Checked -and $ai.Checked
            if ($Uninstall) {$profileData.role='client'; $profileData.ip=''}
            Test-Profile $profileData
            $form.Tag=[pscustomobject]$profileData
            $form.Close()
        } catch { [void][Windows.Forms.MessageBox]::Show($_.Exception.Message,'请检查设置') }
    })
    if ($Inspect) {
        $a.Checked=$true
        if (!$fields.ContainsKey('state')) {throw 'form failed'}
        $b.Checked=$true
        $form.Dispose()
        return
    }
    [void]$form.ShowDialog()
    return $form.Tag
}
if ($HostMode) {
    $cfg=Get-Content -LiteralPath (Get-ProfileFile 'host') -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($cfg.role -ne 'host') {throw '主机配置不正确。'}
} else {
    $cfg=Show-Setup
    if (!$cfg) {return}
    if (!$Uninstall) {
    [void][IO.Directory]::CreateDirectory($store)
    $cfg | ConvertTo-Json | Set-Content -LiteralPath (Get-ProfileFile $cfg.role) -Encoding UTF8
    if ($cfg.role -eq 'host') {
        [IO.File]::WriteAllText("$store\last-host",'1')
        $child=Start-Process -FilePath "$PSHOME\powershell.exe" -Verb RunAs -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -File "' + $PSCommandPath + '" -HostMode') -Wait -PassThru
        exit $child.ExitCode
    }
    if (Test-Path -LiteralPath "$store\last-host") {Remove-Item -LiteralPath "$store\last-host"}
    }
}
Test-Profile $cfg
$target=$cfg.target
$opts=@('-o','ConnectTimeout=10','-o','ServerAliveInterval=15','-o','ServerAliveCountMax=3','-o','StrictHostKeyChecking=ask','-o','ExitOnForwardFailure=yes')
if ($cfg.key) {$opts+=@('-i',$cfg.key,'-o','IdentitiesOnly=yes')}
if ($cfg.alias) {$opts+=@('-o',"HostKeyAlias=$($cfg.alias)")}
if ($Uninstall) {
    if ((Read-Host "将从 $target 卸载统一程序。请先关闭运行窗口，输入 YES 确认") -ne 'YES') {return}
    & $ssh @opts -tt $target "sudo bash -c 'mkdir -p /var/lib/osmedic-unified && flock -n /var/lib/osmedic-unified/role.lock rpm -e osmedic-unified'"
    exit $LASTEXITCODE
}
$guard=$null
$owner=$null
$failure=$null
try {
    $role=$cfg.role
    $ip=if ($cfg.ip) {$cfg.ip} else {'auto'}
    $arguments="$role $ip"
    $forward=@('-L','127.0.0.1:18767:127.0.0.1:18767')
    $port=18767
    if ($role -eq 'host') {
        $local=@(Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object {$_.IPAddress})
        if ($ip -notin $local) {throw "当前 Windows 地址已变化，请修改主机 IP。可选地址 $local"}
        $port=18765
        $forward=@('-L','127.0.0.1:18765:127.0.0.1:18765')
        if ($cfg.peers.Count) {
            foreach ($peer in $cfg.peers) {if ($peer -in $local) {throw '请不要将本机地址填入队友列表。'}}
            $forward+=@('-L',"${ip}:18766:127.0.0.1:18766")
        }
        if ($cfg.state) {$arguments+=" --state $($cfg.state)"}
        if ($cfg.configureAI) {$arguments+=' --configure-ai'}
    } elseif (Test-Path -LiteralPath $publicCA) {
        $bytes=[IO.File]::ReadAllBytes($publicCA)
        if ($bytes.Length -gt 4096 -or [Text.Encoding]::ASCII.GetString($bytes) -notmatch '\A-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----\s*\z') {throw '请使用主机导出的 team-ca.crt 公钥证书。'}
        $arguments+=' --ca '+[Convert]::ToBase64String($bytes)
    }
    if ($role -eq 'host') {
        $guard=Enter-HostSession
        Assert-FreePorts @($port,18766)
        # 切回仅本机模式也要收回上一次的放行。
        Clear-HostRule
    } else {
        Assert-FreePorts @($port)
    }
    Write-Host '正在检查虚拟机。首次 SSH 连接请核对指纹后输入 yes。'
    $check=& $ssh @opts $target "test x86_64 = `$(uname -m) && test -r /sys/kernel/btf/vmlinux && if rpm -q osmedic-unified-1.0.6-1.x86_64 >/dev/null; then echo READY; else mktemp -d /tmp/osmedic.XXXXXXXX; fi"
    if ($LASTEXITCODE) {throw '连接失败，请检查 SSH 设置及 openEuler x86_64 内核 BTF。'}
    $flag=@($check)[-1]
    $install=''
    if ($flag -cne 'READY') {
        if ($flag -cnotmatch '\A/tmp/osmedic\.[A-Za-z0-9]{8}\z') {throw '虚拟机未返回有效安装路径。'}
        Write-Host '正在传输安装包，安装时可能需要输入虚拟机 sudo 密码。'
        & $scp @opts $rpm ("${target}:"+$flag+'/unified.rpm')
        if ($LASTEXITCODE) {throw '安装包传输失败。'}
        $install="cd $flag && echo '$hash  unified.rpm' | sha256sum -c - && sudo -p 'sudo password: ' dnf -y install ./unified.rpm && unlink unified.rpm && cd / && rmdir $flag && "
    }
    if ($role -eq 'host' -and $cfg.peers.Count) {
        Assert-FreePorts @($port,18766)
        $owner='OSMedic host '+[Guid]::NewGuid().ToString('N')
        New-NetFirewallRule -PolicyStore PersistentStore -Name $ruleName -DisplayName $ruleName -Description $owner -Direction Inbound -Action Allow -LocalAddress $ip -RemoteAddress $cfg.peers -Program $ssh -Protocol TCP -LocalPort 18766 -Profile Any -ErrorAction Stop | Out-Null
    }
    $remote=$install+"cd /usr/libexec/osmedic-unified && sudo -p 'sudo password: ' python3 -B -u -m dashboard.unified $arguments"
    Write-Host '请保留本窗口。若等待 sudo，请输入虚拟机密码并回车（不回显）。按 Ctrl+C 退出。'
    & $ssh @opts -tt @forward $target $remote | ForEach-Object {
        $line=$_.Trim()
        if ($role -eq 'host' -and $line -cmatch '^OSMEDIC_CA ([a-zA-Z0-9+/=]+)$') {
            [IO.File]::WriteAllBytes("$store\team-ca.crt",[Convert]::FromBase64String($Matches[1]))
            Write-Host "仅向新接入端分享公钥证书 $store\team-ca.crt"
        } elseif ($role -eq 'host' -and $line -eq 'osmedic dashboard http://127.0.0.1:18765') {
            Write-Host 'http://127.0.0.1:18765/#devices'
            Start-Process 'http://127.0.0.1:18765/#devices'
        } elseif ($role -eq 'client' -and $line -cmatch '^OSMEDIC_VIEW (http://127\.0\.0\.1:18767/#view=[a-zA-Z0-9_-]{43})$') {
            $url=$Matches[1]
            Write-Host "本机专用链接，请勿转发 $url"
            Start-Process $url
        } else {Write-Host $_}
    }
    if ($LASTEXITCODE -notin @(0,130)) {throw "SSH 已退出，返回码 $LASTEXITCODE。请检查上方提示。"}
} catch {
    $failure=$_.Exception.Message
} finally {
    if ($owner) {
        try {Clear-HostRule $owner}
        catch {Write-Warning "未能移除 $ruleName，下次启动将重新核对。$($_.Exception.Message)"}
    }
    if ($guard) {$guard.Dispose()}
}
# 等待用户回车之前先释放规则和主机锁。
if ($null -ne $failure) {
    Write-Host $failure -ForegroundColor Red
    if ($HostMode) {Read-Host '回车关闭'}
    exit 1
}
