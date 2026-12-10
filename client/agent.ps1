param([string]$Base = 'https://farishijazi.github.io/crowd-fleet')
$script:SigningE = 'AQAB'
$script:SigningN = 't6xlLWtBfqzOLD7S0SBpwi64Ol9HEj3ipsgTjS2bHxEiQVTbqG+KOeWq0+tVb1DF+5VryIYJGbOnDA+dDKgkUR8xPVa60R13uBj2DRbANvaLKkvDcfBIb2rtoBdT4lH0yZZliukeNGvY3RnvOR9s89YcPhfl4UyIErH/kyQ/Dk1uefs9pIWe1w2nBi4gyFgCe2y5DPgpNs52soybV6a/W+DUz7tGYFRG3XZ0kr1RrrJrpLutgNm3yJH4imRca3vA9sQ/0uIbTN0Uq9ou8OR0AaOCatQ1Fp2dUYdOjTr5ad9fiZ/3cnKGeqORjeKmKvhSY+WBq0RbWyvHFj7MTzecCQ=='
function Assert-CrowdSignature([byte[]]$Data, [string]$SignatureB64, [string]$E, [string]$N) {
    $rsa = [Security.Cryptography.RSA]::Create()
    try {
        $p = New-Object Security.Cryptography.RSAParameters
        $p.Modulus = [Convert]::FromBase64String($N); $p.Exponent = [Convert]::FromBase64String($E)
        $rsa.ImportParameters($p)
        return $rsa.VerifyData($Data, [Convert]::FromBase64String($SignatureB64), [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    } catch { return $false } finally { $rsa.Dispose() }
}
function Get-DownloadBytes([string]$Url) {
    if (([uri]$Url).Scheme -ne 'https') { throw 'Downloads require HTTPS.' }
    if (-not ('CrowdWebClient' -as [type])) {
        Add-Type @'
using System;
using System.Net;
public class CrowdWebClient : WebClient {
    protected override WebRequest GetWebRequest(Uri uri) {
        var request = base.GetWebRequest(uri); request.Timeout = 30000; return request;
    }
    protected override WebResponse GetWebResponse(WebRequest request) {
        var response = (HttpWebResponse)base.GetWebResponse(request);
        if (response.StatusCode != HttpStatusCode.OK || response.ResponseUri.Scheme != "https") {
            response.Close(); throw new WebException("Download requires HTTPS and HTTP 200.");
        }
        return response;
    }
}
'@ -IgnoreWarnings -WarningAction SilentlyContinue
    }
    $client = New-Object CrowdWebClient
    try { return ,$client.DownloadData($Url) } finally { $client.Dispose() }
}
function Get-SignedBytes([string]$Name, [string]$Base, [string]$Root) {
    $data = $null; $signature = $null
    foreach ($source in @($Base, 'https://raw.githubusercontent.com/FarisHijazi/crowd-fleet/main')) {
        try {
            $data = Get-DownloadBytes ($source.TrimEnd('/') + '/client/' + $Name)
            $signature = Get-DownloadBytes ($source.TrimEnd('/') + '/client/' + [IO.Path]::GetFileNameWithoutExtension($Name) + '.sig')
            break
        } catch { $data = $null; $signature = $null }
    }
    if ($null -eq $data) { throw "Could not download $Name and its signature from either source." }
    if (-not (Assert-CrowdSignature $data ([Text.Encoding]::ASCII.GetString($signature).Trim()) $script:SigningE $script:SigningN)) {
        $dir = Join-Path $Root 'quarantine'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        [IO.File]::WriteAllBytes((Join-Path $dir ("$Name-" + (Get-Date -Format 'yyyyMMddTHHmmssfffffff') + '.bin')), $data)
        throw "Invalid signature for $Name; quarantined, current file retained."
    }
    return ,$data
}
function ConvertFrom-FleetConfig([byte[]]$Bytes) {
    try { $c = [Text.Encoding]::UTF8.GetString($Bytes).TrimStart([char]0xfeff) | ConvertFrom-Json } catch { throw 'Config is not valid JSON.' }
    if (($c.version -isnot [int] -and $c.version -isnot [long]) -or $c.version -lt 1) { throw 'Invalid config version.' }
    if ($c.hub_endpoint -notmatch '\A[a-zA-Z0-9][a-zA-Z0-9.-]*:([0-9]{1,5})\z' -or [int]$Matches[1] -notin 1..65535) { throw 'Invalid hub endpoint.' }
    if ($c.hub_public_key -notmatch '\A[A-Za-z0-9+/]{43}=\z') { throw 'Invalid hub public key.' }
    if ($c.hub_tunnel_ip -notmatch '\A(?:[0-9]{1,3}\.){3}[0-9]{1,3}\z' -or @($c.hub_tunnel_ip.Split('.') | Where-Object { [int]$_ -gt 255 }).Count -or $c.hub_tunnel_ip -eq '0.0.0.0') { throw 'Invalid hub tunnel IP.' }
    if ($c.ssh_authorized_keys -isnot [array] -or -not $c.ssh_authorized_keys.Count) { throw 'SSH authorized keys must be a nonempty array.' }
    foreach ($key in $c.ssh_authorized_keys) {
        if ($key -isnot [string] -or $key -notmatch '\A(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)) [A-Za-z0-9+/]+={0,2}(?: [^\r\n]+)?\z') { throw 'Invalid SSH authorized key.' }
    }
    foreach ($flag in @('rdp', 'docker')) { if ($c.features.$flag -isnot [bool]) { throw "Missing boolean feature: $flag." } }
    if ($null -ne $c.features.rustdesk -and $c.features.rustdesk -isnot [bool]) { throw 'Invalid rustdesk feature.' }
    return $c
}
function Write-Utf8([string]$Path, [string]$Text) { [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding($false))) }
function Invoke-Native([string]$Exe, [string[]]$Arguments) {
    $preference = $ErrorActionPreference
    try { $ErrorActionPreference = 'Continue'; $global:LASTEXITCODE = $null; $output = & $Exe @Arguments 2>&1; $code = $LASTEXITCODE }
    finally { $ErrorActionPreference = $preference }
    if ($null -eq $code -or $code -ne 0) { throw "External command $([IO.Path]::GetFileName($Exe)) failed (exit $code)." }
    return $output
}
function Protect-FleetPath([string]$Path) {
    $acl = Get-Acl -LiteralPath $Path
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @($acl.Access)) { [void]$acl.RemoveAccessRuleSpecific($rule) }
    $inherit = [Security.AccessControl.InheritanceFlags]::None
    if (Test-Path -LiteralPath $Path -PathType Container) { $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit' }
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
        $identity = New-Object Security.Principal.SecurityIdentifier($sid)
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($identity, 'FullControl', $inherit, 'None', 'Allow')))
    }
    $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    Set-Acl -LiteralPath $Path -AclObject $acl
}
function Get-CrowdConf($Config, $Device, [string]$Existing) {
    $key = $Device.wg_private_key; $address = "$($Device.tunnel_ip)/32"
    if ($Existing) {
        $keys = [regex]::Matches($Existing, '(?m)^\s*PrivateKey\s*=\s*(\S+)\s*$')
        $addresses = [regex]::Matches($Existing, '(?m)^\s*Address\s*=\s*(\S+)\s*$')
        if ($keys.Count -ne 1 -or $addresses.Count -ne 1) { throw 'Existing tunnel identity is ambiguous; refusing to replace it.' }
        $key = $keys[0].Groups[1].Value; $address = $addresses[0].Groups[1].Value
    }
    if ($key -notmatch '\A[A-Za-z0-9+/]{43}=\z' -or $address -notmatch '\A(?:[0-9]{1,3}\.){3}[0-9]{1,3}/32\z') { throw 'Invalid tunnel identity.' }
    return "[Interface]`r`nPrivateKey = $key`r`nAddress = $address`r`n`r`n[Peer]`r`nPublicKey = $($Config.hub_public_key)`r`nEndpoint = $($Config.hub_endpoint)`r`nAllowedIPs = $($Config.hub_tunnel_ip)/32`r`nPersistentKeepalive = 25`r`n"
}
function Set-FleetFirewall([string]$HubIP, [switch]$Force) {
    Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue | Disable-NetFirewallRule | Out-Null
    Get-NetFirewallRule -Name 'RemoteDesktop-*' -ErrorAction SilentlyContinue | Disable-NetFirewallRule | Out-Null
    foreach ($entry in @(@('SSH', 22), @('RDP', 3389))) {
        $name = "CrowdFleet-$($entry[0])-HubOnly"; $port = $entry[1]
        $rule = Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
        $valid = $false
        if ($rule) {
            $addresses = @($rule | Get-NetFirewallAddressFilter | Select-Object -ExpandProperty RemoteAddress)
            $filter = $rule | Get-NetFirewallPortFilter
            $valid = $addresses.Count -eq 1 -and $addresses[0] -eq $HubIP -and $filter.LocalPort -eq "$port" -and $filter.Protocol -eq 'TCP' -and $filter.RemotePort -eq 'Any' -and $rule.Enabled -eq 'True' -and $rule.Direction -eq 'Inbound' -and $rule.Action -eq 'Allow' -and $rule.Profile -eq 'Any'
        }
        if ($Force -or -not $valid) {
            if ($rule) { $rule | Remove-NetFirewallRule }
            New-NetFirewallRule -Name $name -DisplayName $name -Direction Inbound -Action Allow -Protocol TCP -LocalPort $port -RemoteAddress $HubIP -Profile Any | Out-Null
        }
    }
}
function Write-AgentLog([string]$Message) {
    $log = Join-Path $root 'agent.log'
    if ((Test-Path $log) -and (Get-Item $log).Length -gt 1MB) { Move-Item -LiteralPath $log -Destination "$log.1" -Force }
    Add-Content -LiteralPath $log -Value "$(Get-Date -Format o) $Message" -Encoding UTF8
}
function Invoke-AgentStep([string]$Name, [scriptblock]$Action) {
    try { & $Action; Write-AgentLog "OK $Name" } catch { Write-AgentLog "ERROR $Name failed: $($_.Exception.Message)" }
}
function Test-ConfigChanged([byte[]]$Next, [byte[]]$Current) {
    $nextConfig = ConvertFrom-FleetConfig $Next
    if (-not $Current) { return $true }
    $currentConfig = ConvertFrom-FleetConfig $Current
    return $nextConfig.version -gt $currentConfig.version -or [Convert]::ToBase64String($Next) -cne [Convert]::ToBase64String($Current)
}
if ($MyInvocation.InvocationName -eq '.') { return }
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$root = Join-Path $env:ProgramData 'CrowdFleet'
$conf = Join-Path $env:ProgramData 'WireGuard\crowd.conf'
$wg = Join-Path $env:ProgramFiles 'WireGuard\wg.exe'
$service = 'WireGuardTunnel$crowd'
$configPath = Join-Path $root 'config.json'
$handshakeAge = $null; $endpoint = $null; $configVersion = $null
Invoke-AgentStep '1 tunnel health' {
    $state = Get-Service $service
    # WireGuard for Windows does not retry a failed start, so Windows has to bring the tunnel back itself.
    Invoke-Native sc.exe @('failure', $service, 'reset=', '86400', 'actions=', 'restart/30000/restart/30000/restart/60000') | Out-Null
    if ($state.Status -ne 'Running') { Start-Service $service }
    $times = @(Invoke-Native $wg @('show', 'crowd', 'latest-handshakes') | ForEach-Object { [long](($_ -split '\s+')[1]) })
    if (-not $times.Count) { throw 'No WireGuard peer handshake data.' }
    $latest = ($times | Measure-Object -Maximum).Maximum
    $script:handshakeAge = if ($latest -gt 0) { [long]([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - $latest) } else { $null }
    # 0 means the hub does not know this peer yet; restarting would achieve nothing.
    if ($latest -gt 0 -and $handshakeAge -gt 300) { Restart-Service $service }
}
Invoke-AgentStep '2 endpoint DNS refresh' {
    $text = Get-Content $conf -Raw
    if ($text -notmatch '(?m)^Endpoint\s*=\s*([^:\s]+):([0-9]+)\s*$') { throw 'Missing peer endpoint.' }
    $hostName = $Matches[1]; $port = $Matches[2]
    if ($text -notmatch '(?m)^PublicKey\s*=\s*(\S+)\s*$') { throw 'Missing peer public key.' }
    $peer = $Matches[1]
    $ips = @([Net.Dns]::GetHostAddresses($hostName) | Where-Object { $_.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork } | ForEach-Object { $_.IPAddressToString })
    if (-not $ips.Count) { throw 'Endpoint has no IPv4 address.' }
    $current = @(Invoke-Native $wg @('show', 'crowd', 'endpoints') | Where-Object { ($_ -split '\s+')[0] -eq $peer })
    $script:endpoint = ($current -split '\s+')[1]
    if (@($ips | ForEach-Object { "${_}:$port" }) -notcontains $endpoint) {
        $script:endpoint = "$($ips[0]):$port"
        Invoke-Native $wg @('set', 'crowd', 'peer', $peer, 'endpoint', $endpoint) | Out-Null
    }
}
Invoke-AgentStep '3 hub-only firewall' {
    $config = ConvertFrom-FleetConfig ([IO.File]::ReadAllBytes($configPath))
    Set-FleetFirewall $config.hub_tunnel_ip
}
# The startup trigger fires every 2 minutes for half an hour; only one run in ~50 minutes reaches the network.
# The stamp is written only after a download succeeded, so an offline PC retries on the next tick.
$lastCheck = Join-Path $root 'last-check'
$updateDue = -not (Test-Path $lastCheck) -or ((Get-Date).ToUniversalTime() - (Get-Item $lastCheck).LastWriteTimeUtc).TotalMinutes -ge 50
Invoke-AgentStep '4 signed config' {
    if (-not $updateDue) { return }
    $bytes = Get-SignedBytes 'config.json' $Base $root
    $config = ConvertFrom-FleetConfig $bytes
    $oldBytes = $null
    if (Test-Path $configPath) { $oldBytes = [IO.File]::ReadAllBytes($configPath) }
    if (-not (Test-ConfigChanged $bytes $oldBytes)) { return }
    $text = Get-Content $conf -Raw
    $next = Get-CrowdConf $config $null $text
    if ($next -cne $text) { Write-Utf8 $conf $next; Protect-FleetPath $conf; Restart-Service $service }
    $keys = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'
    $nextKeys = ($config.ssh_authorized_keys -join "`r`n") + "`r`n"
    if (-not (Test-Path $keys) -or (Get-Content $keys -Raw) -cne $nextKeys) {
        Write-Utf8 $keys $nextKeys; Protect-FleetPath $keys
    }
    Set-FleetFirewall $config.hub_tunnel_ip
    [IO.File]::WriteAllBytes($configPath, $bytes)
    Write-Utf8 (Join-Path $root 'config.version') ([string]$config.version)
}
Invoke-AgentStep '5 signed agent update' {
    if (-not $updateDue) { return }
    $bytes = Get-SignedBytes 'agent.ps1' $Base $root
    Write-Utf8 $lastCheck ([DateTimeOffset]::UtcNow.ToString('o'))
    if ([Convert]::ToBase64String($bytes) -ceq [Convert]::ToBase64String([IO.File]::ReadAllBytes($PSCommandPath))) { return }
    $temp = Join-Path $root 'agent.update.ps1'
    try {
        [IO.File]::WriteAllBytes($temp, $bytes)
        $errors = $null; $tokens = $null
        [void][Management.Automation.Language.Parser]::ParseFile($temp, [ref]$tokens, [ref]$errors)
        if ($errors.Count) { throw 'Signed agent has invalid PowerShell syntax; current agent retained.' }
        [IO.File]::Replace($temp, $PSCommandPath, $null)
    } finally { if (Test-Path $temp) { Remove-Item -LiteralPath $temp -Force } }
}
Invoke-AgentStep '6 status' {
    $state = Get-Service $service -ErrorAction SilentlyContinue
    try { $configVersion = (ConvertFrom-FleetConfig ([IO.File]::ReadAllBytes($configPath))).version } catch { Write-AgentLog 'ERROR Cannot read applied config version.' }
    if ($state -and $state.Status -eq 'Running') {
        try {
            $latest = @(Invoke-Native $wg @('show', 'crowd', 'latest-handshakes') | ForEach-Object { [long](($_ -split '\s+')[1]) }) | Measure-Object -Maximum
            $handshakeAge = if ($null -ne $latest.Maximum) { [long]([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - $latest.Maximum) } else { $null }
            $endpoint = (Invoke-Native $wg @('show', 'crowd', 'endpoints') | Select-Object -First 1) -split '\s+' | Select-Object -Last 1
        } catch { $handshakeAge = $null; $endpoint = $null; Write-AgentLog 'ERROR Cannot read current WireGuard status.' }
    } else { $handshakeAge = $null; $endpoint = $null }
    $status = [ordered]@{timestamp = [DateTimeOffset]::UtcNow.ToString('o'); service_state = $(if ($state) { "$($state.Status)" } else { 'Missing' }); handshake_age = $handshakeAge; endpoint = $endpoint; config_version = $configVersion}
    Write-Utf8 (Join-Path $root 'status.json') ($status | ConvertTo-Json -Compress)
}
