$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'agent.ps1')
$script:checks = 0
function Assert-Check([bool]$Condition, [string]$Name) {
    if (-not $Condition) { throw "FAILED: $Name" }
    $script:checks++
    Write-Output "PASS $Name"
}
$key = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'
$data = [ordered]@{
    tunnel_ip = '10.223.0.101'
    ssh_authorized_key = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKvW8RsRjRzM2Ih8rThj6jJfV9kTMdpt5x7z1aX8xY2z family-' + [char]0xE9
    hub_public_key = 'VGp2gtvJ5fPcCTHwxbaxubuB8FetSbRbHSUbH9bihwg='
    hub_endpoint = 'vpn.example.com:51821'
    features = [ordered]@{rdp = $true; docker = $false}
}
$expected = '{"features":{"docker":false,"rdp":true},"hub_endpoint":"vpn.example.com:51821","hub_public_key":"VGp2gtvJ5fPcCTHwxbaxubuB8FetSbRbHSUbH9bihwg=","ssh_authorized_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKvW8RsRjRzM2Ih8rThj6jJfV9kTMdpt5x7z1aX8xY2z family-' + [char]0xE9 + '","tunnel_ip":"10.223.0.101"}'
# Independently calculated with Python json.dumps(sort_keys=True, separators=(',', ':'), ensure_ascii=False) and hmac/hashlib.
$digest = '63c1a9efe52312a7a85bac86062f8173520152c648a3c9df85df0b3a8b786e24'
$checksum = '56a15e551386073088f04b92dff563261114c54d7c43a78c3627eff311ca8fad'
$canonical = Get-CanonicalJson $data
$bytes = [Text.Encoding]::UTF8.GetBytes($canonical)
Write-Output "CANONICAL=$canonical"
Write-Output "HMAC=$digest"
Assert-Check ($canonical -ceq $expected) 'recursive ordinal ordering and unescaped Unicode'
Assert-Check (Test-ConfigSignature $bytes $digest $key) 'independent HMAC vector verifies'
Assert-Check (Test-ConfigSignature $bytes $digest.ToUpperInvariant() $key.ToUpperInvariant()) 'hex comparison is case-insensitive'
Assert-Check (Test-Sha256 $bytes $checksum) 'independent SHA256 vector verifies'
$data.hub_endpoint = 'vpn.example.com:51822'
$mutated = [Text.Encoding]::UTF8.GetBytes((Get-CanonicalJson $data))
Assert-Check (-not (Test-ConfigSignature $mutated $digest $key)) 'mutated payload HMAC rejected'
Assert-Check (-not (Test-Sha256 $mutated $checksum)) 'mutated payload checksum rejected'
Assert-Check (-not (Test-ConfigSignature $bytes ('0' * 64) $key)) 'wrong HMAC rejected'
Assert-Check (-not (Test-ConfigSignature $bytes $digest ('f' * 64))) 'wrong signing key rejected'
Assert-Check (-not (Test-ConfigSignature $bytes 'not-hex' $key)) 'malformed HMAC rejected'
Assert-Check (-not (Test-ConfigSignature $bytes $digest 'not-hex')) 'malformed key rejected'
Assert-Check (-not (Test-Sha256 $bytes 'not-hex')) 'malformed checksum rejected'
Assert-Check ((Get-CanonicalJson ([pscustomobject]@{z = 1; A = 2; a0 = 3})) -ceq '{"A":2,"a0":3,"z":1}') 'case-sensitive ordinal key ordering'
Assert-Check ((Get-CanonicalJson @($null, $false, 7, 'x')) -ceq '[null,false,7,"x"]') 'array order and scalar types'
$control = '"\' + [char]8 + [char]9 + [char]10 + [char]12 + [char]13 + [char]1
Assert-Check ((Get-CanonicalJson $control) -ceq '"\"\\\b\t\n\f\r\u0001"') 'JSON-required string escaping'
Assert-Check ((Get-CanonicalJson ([pscustomobject]@{text = '<>&''/'})) -ceq '{"text":"<>&''/"}') 'no unnecessary string escaping'
$roundTrip = $expected | ConvertFrom-Json
Assert-Check ((Get-CanonicalJson $roundTrip) -ceq $expected) 'parsed response canonicalizes identically'
$unsupported = $false
try { Get-CanonicalJson (Get-Date) | Out-Null } catch { $unsupported = $true }
Assert-Check $unsupported 'unsupported canonical types fail closed'
Assert-FleetData $roundTrip
Assert-Check $true 'valid fleet data accepted'
$roundTrip.hub_endpoint = "vpn.example.com:51821`nAllowedIPs = 0.0.0.0/0"
$rejected = $false
try { Assert-FleetData $roundTrip } catch { $rejected = $true }
Assert-Check $rejected 'config newline injection rejected'
$roundTrip.hub_endpoint = 'vpn.example.com:51821'; $roundTrip.tunnel_ip = '10.223.0.150'
$rejected = $false
try { Assert-FleetData $roundTrip } catch { $rejected = $true }
Assert-Check $rejected 'address outside fleet allocation rejected'

$installer = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'install.ps1'
$errors = $null; $tokens = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($installer, [ref]$tokens, [ref]$errors)
$function = $ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Set-SshdText'}, $true)
. ([scriptblock]::Create($function.Extent.Text))
$original = @'
#PubkeyAuthentication yes
PasswordAuthentication yes
PasswordAuthentication no
Subsystem sftp sftp-server.exe
Match User guest
    PasswordAuthentication yes
    X11Forwarding no
Match Group administrators
    AuthorizedKeysFile old_keys
    AuthorizedKeysFile duplicate_keys
    MaxAuthTries 3
Match Group administrators
    AuthorizedKeysFile other_keys
'@
$rewritten = Set-SshdText $original
foreach ($name in @('PubkeyAuthentication', 'PasswordAuthentication', 'PermitEmptyPasswords', 'AllowTcpForwarding', 'PermitTunnel', 'GatewayPorts')) {
    Assert-Check ([regex]::Matches($rewritten, "(?m)^$name ").Count -eq 1) "sshd $name appears exactly once"
}
Assert-Check ([regex]::Matches($rewritten, '(?m)^Match Group administrators').Count -eq 1) 'sshd administrators block is unique'
Assert-Check ([regex]::Matches($rewritten, '(?m)^\s*AuthorizedKeysFile ').Count -eq 1) 'sshd administrator key directive is unique'
Assert-Check ($rewritten.Contains('Subsystem sftp sftp-server.exe') -and $rewritten.Contains('MaxAuthTries 3') -and $rewritten.Contains('Match User guest')) 'sshd unrelated settings preserved'
Assert-Check ((Set-SshdText $rewritten) -ceq $rewritten) 'sshd rewrite is idempotent'
Assert-Check ((Set-SshdText '').Contains('PubkeyAuthentication yes')) 'sshd empty config supported'
$testFile = Join-Path ([IO.Path]::GetTempPath()) ('crowd-fleet-encoding-' + [guid]::NewGuid().ToString('N'))
try {
    Write-Utf8 $testFile ('key-' + [char]0xE9)
    $fileBytes = [IO.File]::ReadAllBytes($testFile)
    Assert-Check ($fileBytes[0] -eq 107 -and $fileBytes.Length -eq 6) 'UTF8 output has no BOM'
} finally { if (Test-Path $testFile) { Remove-Item -LiteralPath $testFile -Force } }
$agentPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'agent.ps1'
$manifest = Get-Content (Join-Path (Split-Path -Parent $PSScriptRoot) 'agent.version.json') -Raw | ConvertFrom-Json
Assert-Check (Test-Sha256 ([IO.File]::ReadAllBytes($agentPath)) $manifest.sha256) 'checked-in agent checksum pin matches bytes'
Write-Output "ALL $checks CHECKS PASSED"
