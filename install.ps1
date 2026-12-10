[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$Claim,
    [switch]$DisableUAC,
    [switch]$SkipDocker,
    [string]$InstallUrl = 'https://crowd.fhijazi.com/install.ps1',
    [string]$EnrollUrl = 'https://crowd.fhijazi.com/enroll',
    [string]$ConfigUrl = 'https://crowd.fhijazi.com/config',
    [switch]$Docker
)
$ErrorActionPreference = 'Stop'
$ConfirmPreference = 'None'
if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Install owner-consented CrowdFleet support')) { return }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    if (-not $PSCommandPath) { throw 'Save install.ps1 to disk before running it.' }
    $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $PSCommandPath + '"'))
    foreach ($name in @('Claim', 'InstallUrl', 'EnrollUrl', 'ConfigUrl')) {
        $value = Get-Variable -Name $name -ValueOnly
        if ($value -match '["\r\n]' -or $value.EndsWith('\')) { throw "Invalid $name argument." }
        if ($value) { $arguments += @("-$name", ('"' + $value + '"')) }
    }
    foreach ($name in @('DisableUAC', 'SkipDocker', 'Docker')) { if (Get-Variable -Name $name -ValueOnly) { $arguments += "-$name" } }
    $child = Start-Process powershell -Verb RunAs -ArgumentList $arguments -Wait -PassThru
    exit $child.ExitCode
}
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$root = Join-Path $env:ProgramData 'CrowdFleet'
$conf = Join-Path $env:ProgramData 'WireGuard\crowd.conf'
$buffer = New-Object 'System.Collections.Generic.List[string]'
$logging = $false
$scratch = $null
$privateKey = $null
function Write-InstallLog([string]$Message) {
    foreach ($secret in @($Claim, $privateKey, $signingKey)) { if ($secret) { $Message = $Message.Replace($secret, '[REDACTED]') } }
    Write-Output $Message
    $line = "$(Get-Date -Format o) $Message"
    if ($script:logging) { Add-Content (Join-Path $root 'install.log') $line -Encoding UTF8 } else { $buffer.Add($line) }
}
function Invoke-InstallStep([string]$Name, [scriptblock]$Action) {
    Write-InstallLog "==> $Name"
    & $Action
    Write-InstallLog "OK $Name"
}
function Get-HttpsFile([string]$Url, [string]$Path) {
    if (([uri]$Url).Scheme -ne 'https') { throw 'Downloads require HTTPS.' }
    Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $Path -TimeoutSec 120
}
function Invoke-Msi([string[]]$Arguments) {
    $process = Start-Process "$env:WINDIR\System32\msiexec.exe" -ArgumentList $Arguments -Wait -PassThru
    if ($process.ExitCode -notin @(0, 3010)) { throw "Windows Installer failed (exit $($process.ExitCode))." }
    if ($process.ExitCode -eq 3010) { Write-InstallLog '!! Windows Installer requests a reboot; no reboot will be performed.' }
}
function Get-WireGuardMsi {
    $msi = Join-Path $scratch 'wireguard.msi'
    if (-not (Test-Path $msi)) {
        $architecture = 'amd64'
        if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { $architecture = 'arm64' }
        Get-HttpsFile "https://download.wireguard.com/windows-client/wireguard-$architecture-0.5.3.msi" $msi
        $signature = Get-AuthenticodeSignature $msi
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=WireGuard LLC(?:,|$)') { throw 'WireGuard MSI publisher signature is not valid.' }
    }
    return $msi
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
try {
    foreach ($url in @($InstallUrl, $EnrollUrl, $ConfigUrl)) { if (([uri]$url).Scheme -ne 'https') { throw 'All control-plane URLs must use HTTPS.' } }
    $saved = Join-Path $root 'enrollment.json'
    if (-not (Test-Path $saved) -and [string]::IsNullOrWhiteSpace($Claim)) { throw 'Supply -Claim with an unused enrollment claim code.' }
    $scratch = Join-Path $env:TEMP ('CrowdFleet-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $scratch | Out-Null
    Invoke-InstallStep 'stage checksum-verified agent helpers (no installation)' {
        $script:agentSource = Join-Path $scratch 'agent.ps1'
        $script:manifestSource = Join-Path $scratch 'agent.version.json'
        $localAgent = Join-Path (Split-Path -Parent $PSCommandPath) 'client\agent.ps1'
        if (Test-Path $localAgent) {
            Copy-Item $localAgent $agentSource
            Copy-Item (Join-Path (Split-Path -Parent $localAgent) 'agent.version.json') $manifestSource
        } else {
            Get-HttpsFile ([uri]::new([uri]$InstallUrl, 'agent.ps1').AbsoluteUri) $agentSource
            Get-HttpsFile ([uri]::new([uri]$InstallUrl, 'agent.version.json').AbsoluteUri) $manifestSource
        }
        $script:manifest = Get-Content $manifestSource -Raw | ConvertFrom-Json
        if ($manifest.sha256 -notmatch '\A[0-9a-fA-F]{64}\z' -or (Get-FileHash $agentSource -Algorithm SHA256).Hash -ine $manifest.sha256) { throw 'Agent checksum mismatch; refusing to load helpers.' }
    }
    . $agentSource
    Invoke-InstallStep 'prepare local WireGuard keys without installing' {
        $script:wg = Join-Path $env:ProgramFiles 'WireGuard\wg.exe'
        if (-not (Test-Path $wg)) {
            $msi = Get-WireGuardMsi
            # Administrative extraction stages wg.exe without installing a product before enrollment succeeds.
            Invoke-Msi @('/a', ('"' + $msi + '"'), '/qn', '/norestart', ('TARGETDIR="' + $scratch + '\extracted"'))
            $script:wg = @(Get-ChildItem (Join-Path $scratch 'extracted') -Filter wg.exe -Recurse)[0].FullName
            if (-not $wg) { throw 'Pinned WireGuard MSI did not contain wg.exe.' }
        }
        if (Test-Path $conf) {
            $text = Get-Content $conf -Raw
            if ($text -notmatch '(?m)^PrivateKey\s*=\s*(\S+)\s*$') { throw 'Existing tunnel has no private key; refusing to replace it.' }
            $script:privateKey = $Matches[1]
        } elseif (Test-Path (Join-Path $root 'wireguard.key')) { $script:privateKey = (Get-Content (Join-Path $root 'wireguard.key') -Raw).Trim() }
        else { $script:privateKey = (Invoke-Native $wg @('genkey') | Out-String).Trim() }
        if ($privateKey -notmatch '\A[A-Za-z0-9+/]{43}=\z') { throw 'Local WireGuard key generation failed.' }
        $script:publicKey = ($privateKey | & $wg pubkey 2>$null | Out-String).Trim()
        if ($LASTEXITCODE -ne 0 -or $publicKey -notmatch '\A[A-Za-z0-9+/]{43}=\z') { throw "WireGuard public-key derivation failed (exit $LASTEXITCODE)." }
    }
    Invoke-InstallStep 'enroll before changing the machine' {
        if (Test-Path $saved) {
            $script:enrollment = Get-Content $saved -Raw | ConvertFrom-Json
            $script:signingKey = (Get-Content (Join-Path $root 'config-signing-key') -Raw).Trim()
            if ($enrollment.wireguard_public_key -ne $publicKey) { throw 'Saved enrollment does not match the local WireGuard key.' }
            if (Test-Path $conf) {
                $current = Get-Content $conf -Raw
                foreach ($pair in @(@('Endpoint', 'hub_endpoint'), @('PublicKey', 'hub_public_key'), @('Address', 'tunnel_ip'))) {
                    if ($current -match ('(?m)^' + $pair[0] + '\s*=\s*(\S+)\s*$')) {
                        $value = $Matches[1]
                        if ($pair[0] -eq 'Address') { $value = ($value -split '/')[0] }
                        $enrollment.($pair[1]) = $value
                    }
                }
                $enrollment.ssh_authorized_key = (Get-Content (Join-Path $env:ProgramData 'ssh\administrators_authorized_keys') -Raw).Trim()
            }
            Write-InstallLog 'OK reusing existing enrollment; single-use claim is not consumed again.'
        } else {
            $body = @{claim = $Claim; hostname = $env:COMPUTERNAME; wireguard_public_key = $publicKey; os_version = [Environment]::OSVersion.VersionString} | ConvertTo-Json -Compress
            try { $script:enrollment = Invoke-RestMethod -Method Post -Uri $EnrollUrl -ContentType 'application/json' -Body $body -TimeoutSec 30 }
            catch {
                $status = 'unavailable'; $responseBody = $_.ErrorDetails.Message
                if ($_.Exception.Response) {
                    $status = [int]$_.Exception.Response.StatusCode
                    if (-not $responseBody) {
                        $reader = New-Object IO.StreamReader($_.Exception.Response.GetResponseStream())
                        try { $responseBody = $reader.ReadToEnd() } finally { $reader.Dispose() }
                    }
                }
                Write-InstallLog "!! Enrollment HTTP $status; body: $responseBody"
                throw 'Enrollment failed; no software, service, registry or firewall changes were made.'
            }
            $script:signingKey = $enrollment.config_signing_key
        }
        Assert-FleetData $enrollment
        if ($signingKey -notmatch '\A[0-9a-fA-F]{64}\z') { throw 'Enrollment returned an invalid HMAC signing key.' }
        if (-not $enrollment.config_url) { $enrollment | Add-Member -NotePropertyName config_url -NotePropertyValue $ConfigUrl -Force }
        if (([uri]$enrollment.config_url).Scheme -ne 'https') { throw 'Enrollment config URL must use HTTPS.' }
        $configUri = New-Object UriBuilder($enrollment.config_url)
        if ($configUri.Query -notmatch '(?:^\?|&)device=') {
            $query = $configUri.Query.TrimStart('?')
            if ($query) { $query += '&' }
            $configUri.Query = $query + 'device=' + [uri]::EscapeDataString($env:COMPUTERNAME)
            $enrollment.config_url = $configUri.Uri.AbsoluteUri
        }
    }
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    Protect-FleetPath $root
    $logging = $true
    foreach ($line in $buffer) { Add-Content (Join-Path $root 'install.log') $line -Encoding UTF8 }
    Write-Utf8 (Join-Path $root 'wireguard.key') $privateKey
    Write-Utf8 (Join-Path $root 'config-signing-key') $signingKey
    Protect-FleetPath (Join-Path $root 'config-signing-key')
    $enrollment.PSObject.Properties.Remove('config_signing_key')
    $enrollment | Add-Member -NotePropertyName wireguard_public_key -NotePropertyValue $publicKey -Force
    Write-Utf8 $saved ($enrollment | ConvertTo-Json -Depth 20 -Compress)
    Invoke-InstallStep 'install and harden OpenSSH' {
        $capability = Get-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0'
        if ($capability.State -ne 'Installed') { Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' | Out-Null }
        $sshDir = Join-Path $env:ProgramData 'ssh'
        New-Item -ItemType Directory -Path $sshDir -Force | Out-Null
        $keys = Join-Path $sshDir 'administrators_authorized_keys'
        Write-Utf8 $keys ($enrollment.ssh_authorized_key + "`r`n")
        Protect-FleetPath $keys
        $sshdConfig = Join-Path $sshDir 'sshd_config'
        $sshd = Join-Path $env:WINDIR 'System32\OpenSSH\sshd.exe'
        $default = Join-Path (Split-Path -Parent $sshd) 'sshd_config_default'
        $text = ''
        if (Test-Path $sshdConfig) { $text = Get-Content $sshdConfig -Raw } elseif (Test-Path $default) { $text = Get-Content $default -Raw }
        $next = Set-SshdText $text
        $keygen = Join-Path (Split-Path -Parent $sshd) 'ssh-keygen.exe'
        if (-not (Test-Path $keygen)) { Add-WindowsCapability -Online -Name 'OpenSSH.Client~~~~0.0.1.0' | Out-Null }
        Invoke-Native $keygen @('-A') | Out-Null
        Write-Utf8 $sshdConfig $next
        try { Invoke-Native $sshd @('-t', '-f', $sshdConfig) | Out-Null } catch { Write-Utf8 $sshdConfig $text; throw "sshd.exe -t FAILED: $($_.Exception.Message) Restored the previous configuration; OpenSSH was not restarted." }
        New-Item 'HKLM:\SOFTWARE\OpenSSH' -Force | Out-Null
        New-ItemProperty 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell -Value "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -PropertyType String -Force | Out-Null
        Set-FleetFirewall 22
        Set-Service sshd -StartupType Automatic
        if ((Get-Service sshd).Status -eq 'Running') { Restart-Service sshd } else { Start-Service sshd }
        if (Get-Service ssh-agent -ErrorAction SilentlyContinue) { Set-Service ssh-agent -StartupType Automatic; Start-Service ssh-agent }
    }
    Invoke-InstallStep 'install WireGuard and restricted tunnel' {
        $wireguard = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
        if (-not (Test-Path $wireguard)) {
            try {
                if (-not (Get-Command winget.exe -ErrorAction SilentlyContinue)) { throw 'winget is unavailable.' }
                Invoke-Native winget.exe @('install', '--id', 'WireGuard.WireGuard', '-e', '--silent', '--accept-package-agreements', '--accept-source-agreements', '--disable-interactivity') | Out-Null
            } catch { Write-InstallLog '!! WireGuard winget installation failed; using the signed pinned MSI.' }
            if (-not (Test-Path $wireguard)) { Invoke-Msi @('/i', ('"' + (Get-WireGuardMsi) + '"'), '/qn', '/norestart') }
            if (-not (Test-Path $wireguard)) { throw 'WireGuard installation failed using both winget and the pinned MSI.' }
        }
        New-Item -ItemType Directory -Path (Split-Path -Parent $conf) -Force | Out-Null
        if (-not (Test-Path $conf)) { Write-Utf8 $conf '' }
        Protect-FleetPath $conf
        Write-Utf8 $conf "[Interface]`r`nPrivateKey = $privateKey`r`nAddress = $($enrollment.tunnel_ip)/32`r`n`r`n[Peer]`r`nPublicKey = $($enrollment.hub_public_key)`r`nEndpoint = $($enrollment.hub_endpoint)`r`nAllowedIPs = 10.223.0.1/32`r`nPersistentKeepalive = 25`r`n"
        $service = 'WireGuardTunnel$crowd'
        if (-not (Get-Service $service -ErrorAction SilentlyContinue)) { Invoke-Native $wireguard @('/installtunnelservice', $conf) | Out-Null }
        Set-Service $service -StartupType Automatic
        if ((Get-Service $service).Status -eq 'Running') { Restart-Service $service } else { Start-Service $service }
        Remove-Item -LiteralPath (Join-Path $root 'wireguard.key') -Force
    }
    $edition = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID
    $rdpSupported = $edition -match '^(Professional|Enterprise|Education|IoTEnterprise|Server)'
    Invoke-InstallStep 'configure RDP with NLA and hub-only access' {
        if (-not $rdpSupported) { Write-InstallLog "!! RDP host unsupported on edition $edition; skipped."; return }
        New-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -PropertyType DWord -Value 0 -Force | Out-Null
        $rdp = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
        New-ItemProperty $rdp -Name UserAuthentication -PropertyType DWord -Value 1 -Force | Out-Null
        New-ItemProperty $rdp -Name SecurityLayer -PropertyType DWord -Value 2 -Force | Out-Null
        Set-FleetFirewall 3389
    }
    Invoke-InstallStep 'optional Docker Desktop' {
        if ($SkipDocker) { Write-InstallLog 'OK Docker skipped by -SkipDocker.'; return }
        try {
            $supported = $rdpSupported
            if (-not $supported -and (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
                $wsl = Invoke-Native wsl.exe @('--list', '--verbose') | Out-String
                $supported = ($wsl.Replace([string][char]0, '') -match '(?m)\s2\s*$')
            }
            if (-not ($Docker -or $supported)) { Write-InstallLog '!! Docker unsupported without Pro/Enterprise/Education or an installed WSL2 distribution; skipped.'; return }
            if (Test-Path (Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop.exe')) { return }
            if (-not (Get-Command winget.exe -ErrorAction SilentlyContinue)) { throw 'winget is unavailable.' }
            Invoke-Native winget.exe @('install', '--id', 'Docker.DockerDesktop', '-e', '--silent', '--accept-package-agreements', '--accept-source-agreements', '--disable-interactivity') | Out-Null
        } catch { Write-InstallLog "!! Docker optional installation failed: $($_.Exception.Message); continuing." }
    }
    Invoke-InstallStep 'UAC policy' {
        if ($DisableUAC) {
            $policy = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
            foreach ($name in @('EnableLUA', 'ConsentPromptBehaviorAdmin', 'PromptOnSecureDesktop')) { New-ItemProperty $policy -Name $name -PropertyType DWord -Value 0 -Force | Out-Null }
            Write-InstallLog '!! WARNING: UAC DISABLED BY REQUEST. A REBOOT IS REQUIRED; this installer will NOT reboot.'
        } elseif ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA -eq 0) {
            Write-InstallLog '!! UAC was already off; existing policy was not changed.'
        } else { Write-InstallLog 'OK UAC left on; existing UAC policy was not changed.' }
    }
    Invoke-InstallStep 'install hourly SYSTEM agent' {
        Copy-Item $agentSource (Join-Path $root 'agent.ps1') -Force
        Copy-Item $manifestSource (Join-Path $root 'agent.version.json') -Force
        $settings = @{config_url = $enrollment.config_url; version = $null; rdp_supported = [bool]$rdpSupported}
        Write-Utf8 (Join-Path $root 'config.json') ($settings | ConvertTo-Json -Compress)
        $action = New-ScheduledTaskAction -Execute "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + (Join-Path $root 'agent.ps1') + '"')
        $triggers = @((New-ScheduledTaskTrigger -AtStartup), (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Hours 1)))
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $taskSettings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 15) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
        Register-ScheduledTask -TaskName 'CrowdFleet-Agent' -Action $action -Trigger $triggers -Principal $principal -Settings $taskSettings -Force | Out-Null
    }
    $rdpPath = 'unsupported on this Windows edition'
    if ($rdpSupported) { $rdpPath = "mstsc /v:$($enrollment.tunnel_ip) (through the hub)" }
    Write-InstallLog "OK CrowdFleet installed`nHostname: $env:COMPUTERNAME`nTunnel IP: $($enrollment.tunnel_ip)`nSSH from hub: ssh $env:USERNAME@$($enrollment.tunnel_ip)`nRDP: $rdpPath`nAgent task: CrowdFleet-Agent"
} catch {
    Write-InstallLog "!! Installation failed: $($_.Exception.Message)"
    exit 1
} finally {
    $privateKey = $null; $signingKey = $null; $Claim = $null
    if ($scratch -and (Test-Path -LiteralPath $scratch)) { Remove-Item -LiteralPath $scratch -Recurse -Force }
}
