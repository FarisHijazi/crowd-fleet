param(
    [string]$Id, [string]$Blob, [string]$Base = 'https://farishijazi.github.io/crowd-fleet',
    [string]$Name, [int]$Octet,
    [switch]$DisableUAC, [switch]$DisableFirewall, [switch]$SkipDocker, [switch]$Force
)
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
function Set-SshdText([string]$Text) {
    $directives = [ordered]@{PubkeyAuthentication = 'yes'; PasswordAuthentication = 'no'; PermitEmptyPasswords = 'no'; AllowTcpForwarding = 'no'; PermitTunnel = 'no'; GatewayPorts = 'no'}
    $blocks = [regex]::Split($Text, '(?im)(?=^[ \t]*Match[ \t]+[^\r\n]+)')
    $global = $blocks[0]
    foreach ($name in $directives.Keys) {
        $pattern = '(?im)^[ \t]*#?[ \t]*' + $name + '\s+[^\r\n]*(?:\r?\n|$)'
        $matches = [regex]::Matches($global, $pattern)
        if ($matches.Count) {
            $first = $matches[0].Index
            $global = [regex]::Replace($global, $pattern, '')
            $global = $global.Insert($first, "$name $($directives[$name])`r`n")
        } else { $global = $global.TrimEnd() + "`r`n$name $($directives[$name])`r`n" }
    }
    $others = New-Object 'System.Collections.Generic.List[string]'
    $admin = New-Object 'System.Collections.Generic.List[string]'
    foreach ($block in @($blocks | Select-Object -Skip 1)) {
        $clean = $block
        foreach ($name in $directives.Keys) { $clean = [regex]::Replace($clean, ('(?im)^[ \t]*#?[ \t]*' + $name + '\s+[^\r\n]*(?:\r?\n|$)'), '') }
        if ($clean -match '(?i)^\s*Match\s+Group\s+administrators\s*(?:\r?\n|$)') {
            $body = [regex]::Replace($clean, '^\s*Match[^\r\n]*(?:\r?\n|$)', '')
            $body = [regex]::Replace($body, '(?im)^[ \t]*#?[ \t]*AuthorizedKeysFile\s+[^\r\n]*(?:\r?\n|$)', '')
            if ($body.Trim()) { $admin.Add($body.TrimEnd()) }
        } else { $others.Add($clean.TrimEnd()) }
    }
    return ($global.TrimEnd() + "`r`n" + ($others -join "`r`n") + "`r`nMatch Group administrators`r`n" + ($admin -join "`r`n") + "`r`n    AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys`r`n")
}
function ConvertFrom-DeviceBytes([byte[]]$Bytes) {
    try { $device = [Text.Encoding]::UTF8.GetString($Bytes).TrimStart([char]0xfeff) | ConvertFrom-Json } catch { throw 'Device file is not valid JSON.' }
    if ($device.v -ne 1) { throw 'Unsupported device file version.' }
    foreach ($field in @('name', 'tunnel_ip', 'wg_private_key', 'wg_public_key')) {
        if ($device.$field -isnot [string] -or [string]::IsNullOrWhiteSpace($device.$field) -or $device.$field -match '[\r\n]') { throw "Missing or invalid device field: $field." }
    }
    $created = [DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParse([string]$device.created, [ref]$created)) { throw 'Missing or invalid device field: created.' }
    if ('id' -notin $device.PSObject.Properties.Name -or ($null -ne $device.id -and $device.id -notmatch '\A[a-zA-Z0-9_-]+\z')) { throw 'Missing or invalid device id.' }
    $ip = $null
    if (-not [Net.IPAddress]::TryParse($device.tunnel_ip, [ref]$ip) -or $ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $ip.ToString() -cne $device.tunnel_ip) { throw 'Invalid device tunnel IP.' }
    foreach ($field in @('wg_private_key', 'wg_public_key')) {
        if ($device.$field -notmatch '\A[A-Za-z0-9+/]{43}=\z') { throw "Invalid device field: $field." }
    }
    if ($null -ne $device.rustdesk_password -and ($device.rustdesk_password -isnot [string] -or $device.rustdesk_password -match '[\x00\r\n]')) { throw 'Invalid RustDesk password field.' }
    return $device
}
function Resolve-Device([string]$Id, [string]$Blob, [string]$Base, [string]$Saved, [string]$Name, [int]$Octet) {
    $generated = $false
    if ($Id) {
        # only when a host serving d/ exists
        if ($Id -notmatch '\A[a-zA-Z0-9_-]+\z') { throw 'Invalid -Id.' }
        try { $bytes = Get-DownloadBytes ($Base.TrimEnd('/') + '/d/' + $Id + '.json') }
        catch { throw "Device fetch from primary failed ($($_.Exception.GetType().Name)); no fallback is permitted." }
    } elseif ($Blob) {
        try {
            if ($Blob -notmatch '\A[A-Za-z0-9_-]+={0,2}\z') { throw 'Invalid encoding.' }
            $encoded = $Blob.Replace('-', '+').Replace('_', '/').TrimEnd('=')
            $encoded += '=' * ((4 - $encoded.Length % 4) % 4)
            $bytes = [Convert]::FromBase64String($encoded)
        } catch { throw 'Invalid -Blob base64url encoding.' }
    } elseif (Test-Path -LiteralPath $Saved) { $bytes = [IO.File]::ReadAllBytes($Saved) }
    else {
        Assert-LocalDeviceArgs $Name $Octet
        $bytes = New-LocalDeviceBytes $Name $Octet (Get-WireGuardTool)
        $generated = $true
    }
    $device = ConvertFrom-DeviceBytes $bytes
    if ($Id -and $device.id -cne $Id) { throw 'Device id does not match the requested id.' }
    return [pscustomobject]@{Device = $device; Bytes = $bytes; Generated = $generated}
}
function Assert-LocalDeviceArgs([string]$Name, [int]$Octet) {
    if ($Name -cnotmatch '\A[a-z0-9][a-z0-9-]{0,31}\z' -or $Octet -lt 100 -or $Octet -gt 149) { throw 'Usage: -Name <lowercase-name, 1-32 letters/digits/hyphens> -Octet <100..149>; both are required. Alternatively use -Id, -Blob, or saved device.json.' }
}
function Get-WireGuardMsi([string]$Directory) {
    $msi = Join-Path $Directory 'wireguard.msi'
    $architecture = 'amd64'
    if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { $architecture = 'arm64' }
    [IO.File]::WriteAllBytes($msi, (Get-DownloadBytes "https://download.wireguard.com/windows-client/wireguard-$architecture-0.5.3.msi"))
    $signature = Get-AuthenticodeSignature $msi
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=WireGuard LLC(?:,|$)') { throw 'Invalid WireGuard MSI publisher signature.' }
    return $msi
}
function Get-WireGuardTool {
    $wg = Join-Path $env:ProgramFiles 'WireGuard\wg.exe'
    if (Test-Path $wg) { return $wg }
    $script:scratch = Join-Path $env:TEMP ('CrowdFleet-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:scratch | Out-Null
    Protect-FleetPath $script:scratch
    $msi = Get-WireGuardMsi $script:scratch
    $extracted = Join-Path $script:scratch 'extracted'
    # Administrative extraction stages only wg.exe; no software is installed before config verification.
    $process = Start-Process "$env:WINDIR\System32\msiexec.exe" -ArgumentList @('/a', ('"' + $msi + '"'), '/qn', '/norestart', ('TARGETDIR="' + $extracted + '"')) -Wait -PassThru
    if ($process.ExitCode -ne 0) { throw "WireGuard MSI extraction failed (exit $($process.ExitCode))." }
    $tools = @(Get-ChildItem $extracted -Filter wg.exe -Recurse)
    if ($tools.Count -ne 1) { throw 'WireGuard MSI did not contain exactly one wg.exe.' }
    return $tools[0].FullName
}
function New-LocalDeviceBytes([string]$Name, [int]$Octet, [string]$Wg) {
    Assert-LocalDeviceArgs $Name $Octet
    $privateKey = (Invoke-Native $Wg @('genkey') | Out-String).Trim()
    $publicKey = ($privateKey | & $Wg pubkey 2>$null | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) { throw "WireGuard public-key derivation failed (exit $LASTEXITCODE)." }
    $device = [ordered]@{v = 1; id = $null; name = $Name; tunnel_ip = "10.222.0.$Octet"; wg_private_key = $privateKey; wg_public_key = $publicKey; created = [DateTimeOffset]::UtcNow.ToString('o')}
    $bytes = [Text.Encoding]::UTF8.GetBytes(($device | ConvertTo-Json -Compress))
    ConvertFrom-DeviceBytes $bytes | Out-Null
    return ,$bytes
}
function Save-Device([string]$Path, [byte[]]$Bytes) {
    if (-not (Test-Path $Path)) { Write-Utf8 $Path '' }
    Protect-FleetPath $Path
    [IO.File]::WriteAllBytes($Path, $Bytes)
}
function Write-PeerInstructions($Device) {
    $octet = $Device.tunnel_ip.Split('.')[-1]
    $entry = "$($Device.name):$($Device.wg_public_key):$octet"
    Write-InstallLog "---- the hub does not know this PC yet ----`nrun on ftower:  hub/cf-device adopt $($Device.name) $($Device.wg_public_key) $octet --run`nSUPPORT_WG_PEERS entry: $entry"
    try { Set-Clipboard -Value $entry -ErrorAction Stop } catch { }
}
function Write-InstallLog([string]$Message) {
    Write-Output $Message
    if ($script:logging) { Add-Content (Join-Path $root 'install.log') "$(Get-Date -Format o) $Message" -Encoding UTF8 }
}
function Install-RustDesk([string]$Password) {
    $exe = Join-Path $env:ProgramFiles 'RustDesk\rustdesk.exe'
    if (-not (Test-Path $exe)) {
        $release = Invoke-RestMethod 'https://api.github.com/repos/rustdesk/rustdesk/releases/latest' -TimeoutSec 30
        $asset = @($release.assets | Where-Object { $_.name -match '\Arustdesk-[0-9.]+-x86_64\.exe\z' })
        if ($asset.Count -ne 1 -or $asset[0].browser_download_url -notlike 'https://github.com/rustdesk/rustdesk/releases/download/*') { throw 'Official RustDesk Windows release not found.' }
        $setup = Join-Path $root 'rustdesk-setup.exe'
        try {
            [IO.File]::WriteAllBytes($setup, (Get-DownloadBytes $asset[0].browser_download_url))
            Invoke-Native $setup @('--silent-install') | Out-Null
        } finally { if (Test-Path $setup) { Remove-Item -LiteralPath $setup -Force } }
    }
    if (-not (Test-Path $exe)) { throw 'RustDesk installer did not create the expected executable.' }
    if (-not (Get-Service RustDesk -ErrorAction SilentlyContinue)) { Invoke-Native $exe @('--install-service') | Out-Null }
    Set-Service RustDesk -StartupType Automatic
    Start-Service RustDesk
    # The elevated CLI writes service configuration; user-profile TOML would miss pre-sign-in sessions.
    # Service config: C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config\RustDesk2.toml
    Invoke-Native $exe @('--password', $Password) | Out-Null
}
if ($MyInvocation.InvocationName -eq '.') { return }
$ErrorActionPreference = 'Stop'
$ConfirmPreference = 'None'
$script:logging = $false
$script:scratch = $null
$exitCode = 0
try {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        $command = '[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072; & '
        if ($PSCommandPath) { $command += "'" + $PSCommandPath.Replace("'", "''") + "'" }
        else { $command += "([scriptblock]::Create((New-Object Net.WebClient).DownloadString('" + ($Base.TrimEnd('/') + '/install.ps1').Replace("'", "''") + "')))" }
        foreach ($parameterName in $PSBoundParameters.Keys) {
            $value = $PSBoundParameters[$parameterName]
            if ($value -is [Management.Automation.SwitchParameter]) { $command += " -${parameterName}:`$$([bool]$value)" }
            else { $command += " -$parameterName '" + ([string]$value).Replace("'", "''") + "'" }
        }
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
        Start-Process powershell -Verb RunAs -ArgumentList @('-NoExit', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $encoded) | Out-Null
        Write-Output 'Not elevated: continuing in the new Administrator window.'
        return
    }
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    if ($Base -notmatch '\Ahttps://[^\s"''?#]+\z') { throw '-Base must be an HTTPS base URL without query or fragment.' }
    $root = Join-Path $env:ProgramData 'CrowdFleet'
    $conf = Join-Path $env:ProgramData 'WireGuard\crowd.conf'
    $saved = Join-Path $root 'device.json'
    if ($Name -or $Octet) { Assert-LocalDeviceArgs $Name $Octet }
    $resolved = Resolve-Device $Id $Blob $Base $saved $Name $Octet
    $device = $resolved.Device
    $configBytes = Get-SignedBytes 'config.json' $Base $root
    $config = ConvertFrom-FleetConfig $configBytes
    $existing = ''
    if (Test-Path $conf) { $existing = Get-Content $conf -Raw }
    $tunnel = Get-CrowdConf $config $device $existing
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    Protect-FleetPath $root
    Save-Device $saved $resolved.Bytes
    $script:logging = $true
    Write-InstallLog 'Device and signed config validated; applying installation.'
    $capability = Get-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0'
    if ($capability.State -ne 'Installed') { Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' | Out-Null }
    $sshDir = Join-Path $env:ProgramData 'ssh'
    New-Item -ItemType Directory -Path $sshDir -Force | Out-Null
    $keys = Join-Path $sshDir 'administrators_authorized_keys'
    Write-Utf8 $keys (($config.ssh_authorized_keys -join "`r`n") + "`r`n")
    Protect-FleetPath $keys
    $sshdConfig = Join-Path $sshDir 'sshd_config'
    $sshd = Join-Path $env:WINDIR 'System32\OpenSSH\sshd.exe'
    $default = Join-Path (Split-Path -Parent $sshd) 'sshd_config_default'
    $text = ''
    if (Test-Path $sshdConfig) { $text = Get-Content $sshdConfig -Raw } elseif (Test-Path $default) { $text = Get-Content $default -Raw }
    $keygen = Join-Path (Split-Path -Parent $sshd) 'ssh-keygen.exe'
    if (-not (Test-Path $keygen)) { Add-WindowsCapability -Online -Name 'OpenSSH.Client~~~~0.0.1.0' | Out-Null }
    Invoke-Native $keygen @('-A') | Out-Null
    Write-Utf8 $sshdConfig (Set-SshdText $text)
    try { Invoke-Native $sshd @('-t', '-f', $sshdConfig) | Out-Null }
    catch { Write-Utf8 $sshdConfig $text; throw 'sshd.exe -t failed; previous configuration restored.' }
    New-Item 'HKLM:\SOFTWARE\OpenSSH' -Force | Out-Null
    New-ItemProperty 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell -Value "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -PropertyType String -Force | Out-Null
    Set-Service sshd -StartupType Automatic
    if ((Get-Service sshd).Status -eq 'Running') { Restart-Service sshd } else { Start-Service sshd }
    if (Get-Service ssh-agent -ErrorAction SilentlyContinue) { Set-Service ssh-agent -StartupType Automatic; Start-Service ssh-agent }
    $wireguard = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
    if (-not (Test-Path $wireguard)) {
        try {
            Invoke-Native winget.exe @('install', '--id', 'WireGuard.WireGuard', '-e', '--silent', '--accept-package-agreements', '--accept-source-agreements', '--disable-interactivity') | Out-Null
        } catch { Write-InstallLog 'WireGuard winget installation failed; using the signed pinned MSI.' }
        if (-not (Test-Path $wireguard)) {
            $msi = Join-Path $root 'wireguard.msi'
            try {
                $msi = Get-WireGuardMsi $root
                $process = Start-Process "$env:WINDIR\System32\msiexec.exe" -ArgumentList @('/i', ('"' + $msi + '"'), '/qn', '/norestart') -Wait -PassThru
                if ($process.ExitCode -notin @(0, 3010)) { throw "Windows Installer failed (exit $($process.ExitCode))." }
                if ($process.ExitCode -eq 3010) { Write-InstallLog 'WireGuard requests a reboot; no reboot performed.' }
            } finally { if (Test-Path $msi) { Remove-Item -LiteralPath $msi -Force } }
        }
        if (-not (Test-Path $wireguard)) { throw 'WireGuard installation failed.' }
    }
    New-Item -ItemType Directory -Path (Split-Path -Parent $conf) -Force | Out-Null
    if (-not (Test-Path $conf)) { Write-Utf8 $conf '' }
    Protect-FleetPath $conf
    Write-Utf8 $conf $tunnel
    $service = 'WireGuardTunnel$crowd'
    if (-not (Get-Service $service -ErrorAction SilentlyContinue)) { Invoke-Native $wireguard @('/installtunnelservice', $conf) | Out-Null }
    Set-Service $service -StartupType Automatic
    # Windows itself restarts a tunnel that exited; WireGuard for Windows does not retry a failed start.
    Invoke-Native sc.exe @('failure', $service, 'reset=', '86400', 'actions=', 'restart/30000/restart/30000/restart/60000') | Out-Null
    if ((Get-Service $service).Status -eq 'Running') { Restart-Service $service } else { Start-Service $service }
    Set-FleetFirewall $config.hub_tunnel_ip -Force
    $edition = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID
    $rdpSupported = $edition -match '^(Professional|Enterprise|Education|IoTEnterprise|Server)'
    $rdpState = 'skipped: feature disabled'
    if (-not $rdpSupported) { $rdpState = "skipped: Windows Home/edition $edition cannot host RDP" }
    elseif ($config.features.rdp) {
        New-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -PropertyType DWord -Value 0 -Force | Out-Null
        $rdp = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
        New-ItemProperty $rdp -Name UserAuthentication -PropertyType DWord -Value 1 -Force | Out-Null
        New-ItemProperty $rdp -Name SecurityLayer -PropertyType DWord -Value 2 -Force | Out-Null
        $rdpState = 'enabled with NLA, hub-only firewall rules'
    }
    Write-InstallLog "RDP: $rdpState"
    $dockerState = 'skipped: feature disabled or -SkipDocker'
    if ($config.features.docker -and -not $SkipDocker) {
        try {
            $supported = $rdpSupported
            if (-not $supported -and (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
                $wsl = Invoke-Native wsl.exe @('--list', '--verbose') | Out-String
                $supported = $wsl.Replace([string][char]0, '') -match '(?m)\s2\s*$'
            }
            $dockerExe = Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop.exe'
            if (Test-Path $dockerExe) { $dockerState = 'already installed' }
            elseif (-not $supported) { $dockerState = 'skipped: requires supported edition or WSL2' }
            else {
                Invoke-Native winget.exe @('install', '--id', 'Docker.DockerDesktop', '-e', '--silent', '--accept-package-agreements', '--accept-source-agreements', '--disable-interactivity') | Out-Null
                if (-not (Test-Path $dockerExe)) { throw 'Docker executable missing after install.' }
                $dockerState = 'installed; not started'
            }
        } catch { $dockerState = "optional installation failed: $($_.Exception.Message)" }
    }
    Write-InstallLog "Docker: $dockerState"
    if ($config.features.rustdesk) {
        if (-not $device.rustdesk_password) { Write-InstallLog 'WARNING RustDesk skipped: device file has no rustdesk_password.' }
        else { try { Install-RustDesk $device.rustdesk_password } catch { Write-InstallLog "WARNING RustDesk failed: $($_.Exception.Message)" } }
    }
    [IO.File]::WriteAllBytes((Join-Path $root 'config.json'), $configBytes)
    Write-Utf8 (Join-Path $root 'config.version') ([string]$config.version)
    $agent = Join-Path $root 'agent.ps1'
    $agentReady = $false
    try {
        $agentBytes = Get-SignedBytes 'agent.ps1' $Base $root
        if ($Force -or -not (Test-Path $agent) -or [Convert]::ToBase64String($agentBytes) -cne [Convert]::ToBase64String([IO.File]::ReadAllBytes($agent))) { [IO.File]::WriteAllBytes($agent, $agentBytes) }
        $agentReady = $true
    } catch { Write-InstallLog "ERROR Agent installation: $($_.Exception.Message)" }
    if ($agentReady) {
        $action = New-ScheduledTaskAction -Execute "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $agent + '" -Base "' + $Base + '"')
        # At boot the network is often not up yet and WireGuard for Windows resolves the endpoint only once,
        # so the startup trigger retries every 2 minutes for half an hour; the hourly trigger carries updates.
        $startup = New-ScheduledTaskTrigger -AtStartup
        $startup.Delay = 'PT20S'
        $startup.Repetition = (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 2) -RepetitionDuration (New-TimeSpan -Minutes 30)).Repetition
        $triggers = @($startup, (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Hours 1)))
        $taskPrincipal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 15) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
        Register-ScheduledTask -TaskName 'CrowdFleet-Agent' -Action $action -Trigger $triggers -Principal $taskPrincipal -Settings $settings -Force | Out-Null
    }
    $policy = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    if ($DisableUAC) {
        foreach ($name in @('EnableLUA', 'ConsentPromptBehaviorAdmin', 'PromptOnSecureDesktop')) { New-ItemProperty $policy -Name $name -PropertyType DWord -Value 0 -Force | Out-Null }
        Write-InstallLog 'WARNING: UAC DISABLED BY REQUEST. Reboot required; no reboot performed.'
    } else { Write-InstallLog "UAC unchanged; EnableLUA=$((Get-ItemProperty $policy).EnableLUA)." }
    if ($DisableFirewall) {
        Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled False
        Write-InstallLog 'WARNING: FIREWALL DISABLED FOR DOMAIN, PUBLIC AND PRIVATE BY EXPLICIT REQUEST.'
    } else {
        Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True
        Write-InstallLog 'Firewall ON for Domain, Public and Private; access restricted to the hub.'
    }
    $tunnelIP = [regex]::Match($tunnel, '(?m)^Address = ([^/]+)/32').Groups[1].Value
    Write-InstallLog "Hostname: $env:COMPUTERNAME`nTunnel IP: $tunnelIP`nRun from ftower: ssh -J debian@84.13.147.220 $env:USERNAME@$tunnelIP`nAgent task: CrowdFleet-Agent (verified install: $agentReady)`nRDP: $rdpState`nDocker: $dockerState"
    if ($resolved.Generated) { Write-PeerInstructions $device }
    if (-not $agentReady) { $exitCode = 1 }
} catch {
    Write-InstallLog "ERROR Installation failed: $($_.Exception.Message)"
    $exitCode = 1
} finally {
    if ($script:scratch -and (Test-Path -LiteralPath $script:scratch)) { Remove-Item -LiteralPath $script:scratch -Recurse -Force }
}
# Pasted one-liners run this as a scriptblock, where exit would close the user's window.
if ($PSCommandPath) { exit $exitCode }
