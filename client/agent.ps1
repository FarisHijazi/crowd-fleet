# HMAC-SHA256 over canonical JSON, because PS 5.1 has no Ed25519.
# New agent bytes require a deliberate pin refresh in the repo and installer rerun; the config origin alone cannot authorize code.
[CmdletBinding()]
param()

function Get-CanonicalJson($Value) {
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [bool]) { return $Value.ToString().ToLowerInvariant() }
    if ($Value -is [string]) {
        $s = New-Object Text.StringBuilder
        [void]$s.Append('"')
        foreach ($c in $Value.ToCharArray()) {
            switch ([int]$c) {
                34 { [void]$s.Append('\"') } 92 { [void]$s.Append('\\') }
                8 { [void]$s.Append('\b') } 9 { [void]$s.Append('\t') }
                10 { [void]$s.Append('\n') } 12 { [void]$s.Append('\f') } 13 { [void]$s.Append('\r') }
                default { if ([int]$c -lt 32) { [void]$s.Append(('\u{0:x4}' -f [int]$c)) } else { [void]$s.Append($c) } }
            }
        }
        [void]$s.Append('"'); return $s.ToString()
    }
    if ($Value -is [System.Collections.IDictionary] -or $Value -is [System.Management.Automation.PSCustomObject]) {
        if ($Value -is [System.Collections.IDictionary]) { [string[]]$keys = @($Value.Keys) } else { [string[]]$keys = @($Value.PSObject.Properties.Name) }
        [Array]::Sort($keys, [StringComparer]::Ordinal)
        $parts = foreach ($key in $keys) { (Get-CanonicalJson $key) + ':' + (Get-CanonicalJson $Value.$key) }
        return '{' + ($parts -join ',') + '}'
    }
    if ($Value -is [System.Collections.IEnumerable]) { return '[' + ((@($Value | ForEach-Object { Get-CanonicalJson $_ })) -join ',') + ']' }
    if ($Value -is [int] -or $Value -is [long]) { return $Value.ToString([Globalization.CultureInfo]::InvariantCulture) }
    throw 'Unsupported canonical JSON value.'
}
function Test-Sha256([byte[]]$Bytes, [string]$Expected) {
    if ($Expected -notmatch '\A[0-9a-fA-F]{64}\z') { return $false }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-', '') -ieq $Expected) } finally { $sha.Dispose() }
}
function Test-ConfigSignature([byte[]]$Bytes, [string]$Signature, [string]$Key) {
    if ($Key -notmatch '\A[0-9a-fA-F]{64}\z' -or $Signature -notmatch '\A[0-9a-fA-F]{64}\z') { return $false }
    [byte[]]$keyBytes = 0..31 | ForEach-Object { [Convert]::ToByte($Key.Substring($_ * 2, 2), 16) }
    [byte[]]$expected = 0..31 | ForEach-Object { [Convert]::ToByte($Signature.Substring($_ * 2, 2), 16) }
    $hmac = New-Object Security.Cryptography.HMACSHA256
    try {
        $hmac.Key = $keyBytes
        $actual = $hmac.ComputeHash($Bytes)
        $difference = 0
        for ($i = 0; $i -lt 32; $i++) { $difference = $difference -bor ($actual[$i] -bxor $expected[$i]) }
        return $difference -eq 0
    } finally { $hmac.Dispose(); [Array]::Clear($keyBytes, 0, $keyBytes.Length) }
}
function Write-Utf8([string]$Path, [string]$Text) { [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding($false))) }
function Invoke-Native([string]$Exe, [string[]]$Arguments) {
    $preference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'; $LASTEXITCODE = $null
        $output = & $Exe @Arguments 2>&1
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $preference }
    if ($null -eq $code -or $code -ne 0) {
        $name = [IO.Path]::GetFileName($Exe)
        $detail = ''
        if ($name -ne 'wg.exe') { $detail = ($output | Out-String).Trim() }
        throw "External command $name failed (exit $code). $detail"
    }
    return $output
}
function Protect-FleetPath([string]$Path) {
    # Remove explicit grants too: inheritance removal alone can leave an old Everyone grant.
    $acl = Get-Acl -LiteralPath $Path
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @($acl.Access)) { [void]$acl.RemoveAccessRuleSpecific($rule) }
    $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    Set-Acl -LiteralPath $Path -AclObject $acl
    $grants = @('*S-1-5-32-544:F', '*S-1-5-18:F')
    if (Test-Path -LiteralPath $Path -PathType Container) { $grants = @('*S-1-5-32-544:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F') }
    Invoke-Native "$env:WINDIR\System32\icacls.exe" (@($Path, '/inheritance:r', '/grant:r') + $grants) | Out-Null
}
function Assert-FleetData($Data) {
    if ($Data.tunnel_ip -notmatch '\A10\.223\.0\.(10[0-9]|1[1-3][0-9]|14[0-9])\z') { throw 'Invalid fleet tunnel IP.' }
    if ($Data.hub_endpoint -notmatch '\A[a-zA-Z0-9][a-zA-Z0-9.-]*:([0-9]{1,5})\z' -or [int]$Matches[1] -notin 1..65535) { throw 'Invalid hub endpoint.' }
    if ($Data.hub_public_key -notmatch '\A[A-Za-z0-9+/]{43}=\z' -or [Convert]::FromBase64String($Data.hub_public_key).Length -ne 32) { throw 'Invalid hub public key.' }
    if ($Data.ssh_authorized_key -notmatch '\A(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)) [A-Za-z0-9+/]+={0,2}(?: [^\r\n]+)?\z') { throw 'Invalid SSH public key.' }
}
function Set-FleetFirewall([int]$Port) {
    $name = "CrowdFleet-TCP-$Port"
    $rule = Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
    $valid = $false
    if ($rule) {
        $address = @($rule | Get-NetFirewallAddressFilter | Select-Object -ExpandProperty RemoteAddress)
        $filter = $rule | Get-NetFirewallPortFilter
        $valid = ($address.Count -eq 1 -and $address[0] -eq '10.223.0.1' -and $filter.LocalPort -eq "$Port" -and $filter.Protocol -eq 'TCP' -and $rule.Enabled -eq 'True' -and $rule.Direction -eq 'Inbound' -and $rule.Action -eq 'Allow')
    }
    if (-not $valid) {
        if ($rule) { $rule | Remove-NetFirewallRule }
        New-NetFirewallRule -Name $name -DisplayName $name -Direction Inbound -Action Allow -Protocol TCP -LocalPort $Port -RemoteAddress 10.223.0.1 -Profile Any | Out-Null
    }
    # Windows' built-in broad allow rules otherwise override the restricted fleet rule.
    Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True | Where-Object { $_.Name -ne $name } | ForEach-Object {
        $filter = $_ | Get-NetFirewallPortFilter
        if (@($filter.LocalPort) -contains "$Port" -or ($Port -eq 3389 -and $_.Name -like 'RemoteDesktop-*') -or ($Port -eq 22 -and $_.Name -like 'OpenSSH-Server-*')) { $_ | Set-NetFirewallRule -RemoteAddress 10.223.0.1 | Out-Null }
    }
}
function Write-AgentLog([string]$Message) {
    $log = Join-Path $root 'agent.log'
    if ((Test-Path $log) -and (Get-Item $log).Length -gt 1MB) { Move-Item -LiteralPath $log -Destination "$log.1" -Force }
    Add-Content -LiteralPath $log -Value "$(Get-Date -Format o) $Message" -Encoding UTF8
}
function Invoke-AgentStep([string]$Name, [scriptblock]$Action) {
    try { & $Action; Write-AgentLog "OK $Name" } catch { Write-AgentLog "!! $Name failed: $($_.Exception.Message)" }
}
if ($MyInvocation.InvocationName -eq '.') { return }
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$root = Join-Path $env:ProgramData 'CrowdFleet'
$conf = Join-Path $env:ProgramData 'WireGuard\crowd.conf'
$wg = Join-Path $env:ProgramFiles 'WireGuard\wg.exe'
$service = 'WireGuardTunnel$crowd'
$settings = $null; $release = $null; $accepted = $null; $handshakeAge = $null; $endpoint = $null; $configVersion = $null
Invoke-AgentStep 'load local state' {
    $script:settings = Get-Content (Join-Path $root 'config.json') -Raw | ConvertFrom-Json
    $script:release = Get-Content (Join-Path $root 'agent.version.json') -Raw | ConvertFrom-Json
    $script:configVersion = $settings.version
    if (-not (Test-Sha256 ([IO.File]::ReadAllBytes($PSCommandPath)) $release.sha256)) { throw 'Installed agent checksum does not match its manifest.' }
}
Invoke-AgentStep 'WireGuard health' {
    if ((Get-Service $service).Status -ne 'Running') { Start-Service $service }
    $times = @(Invoke-Native $wg @('show', 'crowd', 'latest-handshakes') | ForEach-Object { [long](($_ -split '\s+')[1]) })
    $latest = ($times | Measure-Object -Maximum).Maximum
    if ($null -eq $latest) { throw 'No WireGuard peer handshake data.' }
    $script:handshakeAge = [long]([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - $latest)
    if ($handshakeAge -gt 300) { Restart-Service $service }
}
Invoke-AgentStep 'endpoint DNS refresh' {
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
        Restart-Service $service
        Invoke-Native $wg @('set', 'crowd', 'peer', $peer, 'endpoint', $endpoint) | Out-Null
    }
}
Invoke-AgentStep 'SSH firewall' { Set-FleetFirewall 22 }
Invoke-AgentStep 'RDP firewall' { if ($settings.rdp_supported) { Set-FleetFirewall 3389 } }
Invoke-AgentStep 'verify config' {
    $url = [uri]$settings.config_url
    if ($url.Scheme -ne 'https') { throw 'Config URL must use HTTPS.' }
    $key = (Get-Content (Join-Path $root 'config-signing-key') -Raw).Trim()
    try { $payload = Invoke-RestMethod -Uri $url -Headers @{Authorization = "Bearer $key"} -TimeoutSec 30 }
    catch {
        if ($_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq 403) {
            $quarantine = Join-Path $root 'quarantine'
            New-Item $quarantine -ItemType Directory -Force | Out-Null
            Write-Utf8 (Join-Path $quarantine ((Get-Date -Format 'yyyyMMddTHHmmssfffffff') + '.json')) '{"error":"Config access forbidden","status":403}'
        }
        throw 'Config request failed; nothing applied.'
    }
    $verified = $false
    try { $bytes = [Text.Encoding]::UTF8.GetBytes((Get-CanonicalJson $payload.data)); $verified = Test-ConfigSignature $bytes $payload.signature $key } catch { $verified = $false }
    if (-not $verified) {
        $quarantine = Join-Path $root 'quarantine'
        New-Item $quarantine -ItemType Directory -Force | Out-Null
        Write-Utf8 (Join-Path $quarantine ((Get-Date -Format 'yyyyMMddTHHmmssfffffff') + '.json')) ($payload | ConvertTo-Json -Depth 20 -Compress)
        throw 'Invalid HMAC-SHA256 signature; config quarantined, not applied.'
    }
    Assert-FleetData $payload.data
    $script:accepted = $payload
}
Invoke-AgentStep 'apply verified config' {
    if ($null -eq $accepted) { return }
    $text = Get-Content $conf -Raw
    $next = [regex]::Replace($text, '(?m)^Endpoint\s*=.*$', "Endpoint = $($accepted.data.hub_endpoint)")
    $next = [regex]::Replace($next, '(?m)^PublicKey\s*=.*$', "PublicKey = $($accepted.data.hub_public_key)")
    if ($next -ne $text) { Write-Utf8 $conf $next; Protect-FleetPath $conf; Restart-Service $service }
    $keys = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'
    if ((Get-Content $keys -Raw).Trim() -ne $accepted.data.ssh_authorized_key) {
        Write-Utf8 $keys ($accepted.data.ssh_authorized_key + "`r`n"); Protect-FleetPath $keys
    }
    $script:configVersion = $accepted.version
    $settings.version = $configVersion
    Write-Utf8 (Join-Path $root 'config.json') ($settings | ConvertTo-Json -Compress)
}
Invoke-AgentStep 'agent self-update' {
    $updateUrl = New-Object UriBuilder($settings.config_url)
    $updateUrl.Query = ''; $updateUrl.Path = $updateUrl.Path.TrimEnd('/') + '/agent'
    $advertised = Invoke-RestMethod -Uri $updateUrl.Uri -TimeoutSec 30
    if ([version]$advertised.version -le [version]$release.version) { return }
    if ($advertised.sha256 -ine $release.sha256) { throw 'Agent update differs from the local pin; refresh the repo pin and rerun the installer deliberately.' }
    $url = [uri]$advertised.url
    if ($url.Scheme -ne 'https' -or $url.Host -ne 'raw.githubusercontent.com' -or $url.AbsolutePath -notmatch '^/FarisHijazi/crowd-fleet/[^/]+/client/agent\.ps1$') { throw 'Agent update must be a raw crowd-fleet GitHub agent file.' }
    $temp = Join-Path $root 'agent.update.ps1'
    try {
        Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $temp -TimeoutSec 60
        if (-not (Test-Sha256 ([IO.File]::ReadAllBytes($temp)) $advertised.sha256) -or -not (Test-Sha256 ([IO.File]::ReadAllBytes($temp)) $release.sha256)) { throw 'Agent update checksum mismatch; not applied.' }
        $errors = $null; $tokens = $null
        [void][Management.Automation.Language.Parser]::ParseFile($temp, [ref]$tokens, [ref]$errors)
        if ($errors.Count) { throw 'Agent update has invalid PowerShell syntax.' }
        Move-Item -LiteralPath $temp -Destination (Join-Path $root 'agent.ps1') -Force
        $script:release = [pscustomobject]@{version = $advertised.version; sha256 = $advertised.sha256}
        Write-Utf8 (Join-Path $root 'agent.version.json') ($release | ConvertTo-Json -Compress)
    } finally { if (Test-Path $temp) { Remove-Item -LiteralPath $temp -Force } }
}
Invoke-AgentStep 'write status' {
    $state = Get-Service $service -ErrorAction SilentlyContinue
    $status = [ordered]@{timestamp = [DateTimeOffset]::UtcNow.ToString('o'); service_status = $(if ($state) { "$($state.Status)" } else { 'Missing' }); last_handshake_age = $handshakeAge; endpoint = $endpoint; config_version = $configVersion; agent_version = $release.version}
    Write-Utf8 (Join-Path $root 'status.json') ($status | ConvertTo-Json -Compress)
}
