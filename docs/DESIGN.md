# crowd-fleet design contract

Every component is written against this file. Change a value here only in the same commit as every
consumer.

## What this is

A **non-interactive, single-command** installer for owner-consented family PCs that the operator reaches
over an isolated WireGuard tunnel, plus an **hourly self-heal agent** on each PC that also applies signed
updates. The repository is public and contains no secrets.

## Topology

```
family Windows PC                     Oracle arm-1 (hub)                     ftower (operator host)
10.222.0.100-149/32      --WireGuard--> wg0: 10.222.0.1/24, UDP 51820       crowd-fleet checkout + signing key
AllowedIPs = 10.222.0.1/32             ip_forward = 0, fleet_guard nft        device files + signed releases
                                        SUPPORT_WG_PEERS (cloud-fleet PR 3)    static files for crowd.fhijazi.com
```

* The crowd fleet rides the fleet's **existing** `wg0` on arm-1 through its `SUPPORT_WG_PEERS` class
  (cloud-fleet branch `support-peers`, PR 3). It owns the peer confinement: a support peer may originate
  **nothing** on the hub (no sshd, no proxy on `:3130`, not even ping); the hub reaches the peer, and the
  peer's replies ride the `ct state established,related` rule.
* Nothing here creates a second WireGuard interface, subnet, nftables table or cloud firewall port.
* Hub public key `VGp2gtvJ5fPcCTHwxbaxubuB8FetSbRbHSUbH9bihwg=`. Endpoint
  `crowd-fleet.fhijazi.com:51820` (DNS-only A record to `145.241.152.196`, TTL 300).
* Peer addresses are `10.222.0.100` to `10.222.0.149`, one `/32` each. A peer's own `AllowedIPs` is
  exactly `10.222.0.1/32`. No `0.0.0.0/0` anywhere.
* The operator reaches a PC from the hub: `ssh -J debian@84.13.147.220 <user>@10.222.0.<octet>` (the
  OCI key lives only on ftower, so run it there).

## Enrollment happens offline. There is no enrollment API.

WireGuard needs the hub to know the peer's public key before the tunnel exists, so a device-generated
keypair would force a public, stateful, firewall-writing enrollment endpoint. Instead the **operator**
generates the device's keypair on ftower and hands the PC a single device file:

1. On ftower: `hub/cf-device new <name>` generates the keypair, takes the next free octet, writes the
   device file into the static web root under an unguessable id, records it in the operator ledger, and
   prints two things: the `SUPPORT_WG_PEERS` entry for the hub, and the one-liner for the PC.
2. On the PC, the operator pastes the one-liner:
   ```powershell
   powershell -NoProfile -c "irm https://crowd.fhijazi.com/install.ps1 -OutFile $env:TEMP\cf.ps1; powershell -NoProfile -ExecutionPolicy Bypass -File $env:TEMP\cf.ps1 -Id <id>"
   ```
   `install.ps1` re-launches itself elevated (one UAC prompt) and then runs with **no further input**.
3. `install.ps1` fetches `d/<id>.json` (device-specific, secret-bearing) and the signed, fleet-wide
   `client/config.json`. On later runs it reuses `C:\ProgramData\CrowdFleet\device.json` and needs no id.

`-Blob <base64url>` is an alternative to `-Id`: the same device file inline. It needs no host beyond the
public repository and is the form to use until something serves `d/`.

**The setup command** (built and copied by `index.html`, served at https://farishijazi.com/crowd-fleet/).
It is pasted, so it runs as a scriptblock: the installer never calls `exit` there, and when not elevated it
opens an Administrator window that downloads and runs itself again with the same arguments. With `-Name <name> -Octet <n>` the PC generates its **own** keypair, writes its
own `device.json`, and completes the whole install. Nothing is copied to the PC. The installer prints the
`SUPPORT_WG_PEERS` entry (`name:public_key:octet`) and puts it on the clipboard; the operator runs
`hub/cf-device adopt <name> <public_key> <octet> --run` on ftower, and the hourly agent brings the tunnel up
by itself:
```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force; [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor 3072; & ([scriptblock]::Create((New-Object System.Net.WebClient).DownloadString('https://farishijazi.github.io/crowd-fleet/install.ps1'))) -Name grandma-pc -Octet 101
```

Device file (`d/<id>.json`, never committed):
```json
{"v":1,"id":"k7qx2m4p","name":"grandma-pc","tunnel_ip":"10.222.0.100",
 "wg_private_key":"<base64>","wg_public_key":"<base64>","created":"2026-12-10T18:00:00Z"}
```

## Signed releases (no shared secrets, no server state)

Authenticity uses an **RSA-2048 signature over the exact file bytes** (PKCS#1 v1.5, SHA-256). The PC holds
only the public key, so a compromised PC cannot forge an update for any other PC, and nothing secret is
shipped to or stored on any PC.

* Private key: `~/.config/crowd-fleet/signing.pem` on ftower, mode 0600, never in this repository.
* Public key: `client/signing-public-key.json` = `{"e":"<base64 exponent>","n":"<base64 modulus>"}`,
  committed, and its `e`/`n` values embedded as constants in `install.ps1` and `client/agent.ps1`.
  Verify in PowerShell 5.1 and 7 with .NET only:
  `[System.Security.Cryptography.RSA]::Create()`, `ImportParameters` (Modulus, Exponent), then
  `VerifyData($bytes, $sig, [System.Security.Cryptography.HashAlgorithmName]::SHA256,
  [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)`.
* Signed files: `client/config.json` (`client/config.sig`) and `client/agent.ps1` (`client/agent.sig`).
  A `.sig` is the base64 signature as one line. Sign with `hub/cf-sign`.
* Download **as bytes** (`WebClient.DownloadData` or `Invoke-WebRequest -OutFile`); never verify a string
  that went through a decode/re-encode. A failed verification is never applied: log it, keep the current
  file, write the rejected bytes under `C:\ProgramData\CrowdFleet\quarantine\`.

**Fleet-wide config** (`client/config.json`, public, signed):
```json
{
  "version": 1,
  "hub_endpoint": "crowd-fleet.fhijazi.com:51820",
  "hub_public_key": "VGp2gtvJ5fPcCTHwxbaxubuB8FetSbRbHSUbH9bihwg=",
  "hub_tunnel_ip": "10.222.0.1",
  "ssh_authorized_keys": ["ssh-ed25519 AAAA... comment"],
  "features": {"rdp": true, "docker": true}
}
```
Only data is ever fetched and applied. The one exception is the agent's own file, which is accepted only
with a valid signature.

## Sources

Files come from GitHub, tried in this order:

1. `https://farishijazi.github.io/crowd-fleet/` (GitHub Pages on this repository, the primary source)
2. `https://raw.githubusercontent.com/FarisHijazi/crowd-fleet/main/`

Paths: `install.ps1`, `client/agent.ps1`, `client/agent.sig`, `client/config.json`, `client/config.sig`.

## What the installer does on the PC

Idempotent throughout; re-running repairs rather than duplicates.

1. Elevate if needed (the single UAC prompt), then no prompts at all.
2. Resolve the device: `-Id`, `-Blob`, `-Name`/`-Octet` (generate the keypair here), or the saved
   `device.json`. Then fetch and **verify** the config. Stop with a clear message and an unchanged
   machine if either fails.
3. OpenSSH Server capability if missing. Write
   `C:\ProgramData\ssh\administrators_authorized_keys` with every key in `ssh_authorized_keys`, UTF-8
   without BOM, ACL = inheritance removed, full control for `*S-1-5-18` and `*S-1-5-32-544` only
   (well-known SIDs, locale independent). In `sshd_config` set each of these exactly once (rewrite in
   place if present, else append): `PubkeyAuthentication yes`, `PasswordAuthentication no`,
   `PermitEmptyPasswords no`, `AllowTcpForwarding no`, `PermitTunnel no`, `GatewayPorts no`, and a
   `Match Group administrators` block with `AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys`.
   `sshd.exe -t` must pass. Set `HKLM\SOFTWARE\OpenSSH\DefaultShell` to Windows PowerShell.
   `sshd` and `ssh-agent` Automatic and running (`ssh-agent` may be absent on Home).
4. WireGuard: winget, else the pinned MSI. Write `C:\ProgramData\WireGuard\crowd.conf`:
   `[Interface] PrivateKey`, `Address = <tunnel_ip>/32` (no `DNS =` line); `[Peer] PublicKey`,
   `Endpoint`, `AllowedIPs = 10.222.0.1/32`, `PersistentKeepalive = 25`. Install as the
   `WireGuardTunnel$crowd` service, startup **Automatic**, running. An existing private key or address in
   that file is never replaced by one from a download.
5. Firewall: leave it on. Disable the broad `OpenSSH-Server-In-TCP` rule and create
   `CrowdFleet-SSH-HubOnly` (TCP 22) and `CrowdFleet-RDP-HubOnly` (TCP 3389), each with
   `-RemoteAddress 10.222.0.1` only.
6. Remote Desktop: `fDenyTSConnections = 0`, NLA on (`UserAuthentication = 1`, `SecurityLayer = 2`).
   Skipped with a clear message on Windows Home, which cannot host RDP.
7. Docker Desktop via winget when the edition or WSL2 allows. A Docker failure never fails the install.
8. Agent: fetch `client/agent.ps1` + `agent.sig`, verify, install to
   `C:\ProgramData\CrowdFleet\agent.ps1`. Scheduled task `CrowdFleet-Agent`, as SYSTEM, at startup and
   hourly.
9. Explicit opt-ins only, each announced in the log: `-DisableUAC` (UAC is not needed for SSH) and
   `-DisableFirewall` (not needed either; the scoped rules above already admit everything required).
10. Log to `C:\ProgramData\CrowdFleet\install.log`. Never log a private key. End with a summary: hostname,
    tunnel IP, the SSH command, the agent task.

## The agent (`client/agent.ps1`, SYSTEM, startup + hourly)

Each step is independent; one failure is logged and the rest still run.

1. Tunnel service: start if stopped; restart if the last handshake is older than 5 minutes.
2. Re-resolve the endpoint hostname and compare with the running peer's endpoint. WireGuard for Windows
   resolves it only when the service starts, so if the address changed, `wg set crowd peer <pub> endpoint
   <ip>:<port>` and restart the service.
3. Restore the two firewall rules if missing or wrong.
4. Fetch and verify `client/config.json`; apply only what changed: endpoint or hub key (rewrite `crowd.conf`,
   preserving `PrivateKey` and `Address`, then restart the tunnel), authorized keys (rewrite + ACL).
   Skip a config whose `version` is not newer than the applied one.
5. Fetch and verify `client/agent.ps1`; on a valid signature, replace itself through a temp file.
6. Write `status.json` (timestamp, service state, handshake age, endpoint, config version) and append to
   `agent.log`, rotating past 1 MB.

## Repository layout

| Path | What |
|---|---|
| `install.ps1` | The installer. |
| `client/agent.ps1`, `client/agent.sig` | The agent and its signature. |
| `client/config.json`, `client/config.sig` | The fleet-wide signed config. |
| `client/signing-public-key.json` | RSA public key (`e`, `n`). |
| `client/tests/` | Pure-logic tests, run on Linux with `pwsh`. |
| `hub/cf-device` | Operator CLI: `new`, `list`, `remove`, `prune`, `apply`. |
| `hub/cf-sign` | Signs `client/config.json` and `client/agent.ps1`. |
| `hub/README.md` | Running it on ftower; adding a PC; revoking one; verification. |
| `docs/` | This contract and operating notes. |

## Operator state on ftower (never in this repository)

* `~/.config/crowd-fleet/signing.pem` — the signing private key.
* `~/.config/crowd-fleet/devices.json` — ledger: `{id, name, octet, created}` per device. It stores only
  what the hub's `SUPPORT_WG_PEERS` cannot: the id and the device file. Public keys are read from
  `SUPPORT_WG_PEERS`, which stays the hub's single source of truth for peers.
* `<repo>/d/<id>.json` — device files, unguessable ids, removed by `cf-device prune` after 24 h. Nothing
  serves them today; they exist so the operator can re-copy a one-liner. A device key lets its holder connect
  as that one peer, which can originate nothing on the hub.

## Applying a peer to the hub is a separate, explicit step

`cf-device new` never changes the hub. It prints the `SUPPORT_WG_PEERS` entry and the command that applies
it. `cf-device apply <name>` (or `adopt` for a PC-generated key) appends the entry to `SUPPORT_WG_PEERS` in
`sites/oci/fleet.env`, brings the generated peer list forward with the fleet's own generator, and runs the
fleet's WireGuard role, which restarts `wg0` on arm-1 and briefly drops every fleet tunnel: batch new PCs
into one apply. It requires the cloud-fleet pin to include PR 3; if the pin is older it refuses and says so,
because an ignored entry would leave the tunnel permanently unconnected.

## Release procedure

1. Edit `client/config.json` or `client/agent.ps1`, bump `version` for a config change.
2. On ftower: `hub/cf-sign`, then commit both file and `.sig`.
3. Push. ftower's checkout fast-forwards on its timer; PCs pick the change up within the hour.
