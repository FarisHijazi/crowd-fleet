# crowd-fleet design contract

Every component below is written against this file. Do not change a value here without changing every
consumer in the same commit.

## Topology

```
family Windows PC                Oracle arm-1 (hub)              ftower (control plane)
10.223.0.100-149/32   --WG-->    wg-crowd: 10.223.0.1/24         enrollment API + agent web root
                              UDP/51821                          (behind the existing tunnel
                              ip_forward = 0                       ingress, never public)
```

* The crowd fleet uses its **own** WireGuard interface `wg-crowd` on arm-1, subnet `10.223.0.0/24`,
  UDP port `51821`. The existing fleet interface `wg0` (`10.222.0.0/24`, UDP `51820`) and its
  `fleet_guard` nftables table are **not** touched.
* The hub's public key is `VGp2gtvJ5fPcCTHwxbaxubuB8FetSbRbHSUbH9bihwg=`.
* `crowd-fleet.fhijazi.com` is a DNS-only A record to `145.241.152.196` (arm-1), TTL 300.

## Hard isolation rules (hub side, `wg-crowd`)

1. `net.ipv4.ip_forward = 0` on arm-1. A peer can therefore never route through the hub.
2. nftables table `inet crowd_guard`, scoped to `iifname "wg-crowd"`:
   * `forward` chain: `iifname "wg-crowd" drop` and `oifname "wg-crowd" drop`. Peers never reach each
     other and never reach the fleet `wg0` subnet, the LAN, or the internet.
   * `input` chain: `iifname "wg-crowd" ct state established,related accept`, then
     `iifname "wg-crowd" drop`. The peer cannot open any new connection to the hub, so it cannot reach
     the hub's `sshd`, the `gost` proxy on `:3130`, or any other hub service.
   * The hub may initiate **outbound** to a peer (that is how the operator SSHes in), and the peer's
     replies are accepted by the `established,related` rule above.
3. Each peer's `AllowedIPs` on the hub is exactly one `/32`. The peer's own `AllowedIPs` in its
   client config is exactly the hub `/32` (`10.223.0.1/32`). No `0.0.0.0/0` anywhere.

## Ports reachable from a peer

| Port | Direction | Rule |
|---|---|---|
| 22/tcp (SSH) | peer -> hub | **blocked** by the `input` drop above |
| 3130/tcp (gost proxy) | peer -> hub | **blocked** (different interface, and dropped) |
| 3389/tcp (RDP) | peer -> hub | **blocked** |

The operator reaches a peer from the hub, on `10.223.0.<octet>`.

## Enrollment

The PC never carries a pre-shared secret in git. Flow:

1. The operator (from ftower) creates a **claim code** for a device name:
   `hub/cf-claim create <device-name>` → prints a short code, e.g. `K7QX-2M4P`, valid for 1 hour.
   Claim codes live only in the hub's state file, never in this repo.
2. The operator runs the one-line installer on the PC:
   ```powershell
   iwr https://crowd-fleet.fhijazi.com/install.ps1 -OutFile $env:TEMP\cf-install.ps1; powershell -NoProfile -ExecutionPolicy Bypass -File $env:TEMP\cf-install.ps1 -Claim K7QX-2M4P
   ```
   `install.ps1` re-launches itself elevated (UAC prompt only) and then runs with **no further input**.
3. The PC generates its own WireGuard keypair locally and POSTs its public key, hostname and claim
   code to the enrollment API on ftower.
4. The API validates the code, assigns the next free address in `10.223.0.100-149`, adds the peer to
   `wg-crowd` on arm-1 over SSH, and returns:
   * `tunnel_ip` (the assigned `/32`)
   * `hub_public_key`
   * `hub_endpoint` (`crowd-fleet.fhijazi.com:51821`)
   * `ssh_authorized_key` (the operator's public key, from the hub config)
   * `config` (a signed, JSON, data-only blob; the agent polls this and applies it)
5. The API marks the claim code used. Codes are single use.

**No claim code, device key, private key or peer secret is ever committed to this repository.** The
repo contains only public material: scripts, the hub public key, and the operator's SSH public key.

## Signing

* The config blob is signed with **Ed25519** (`minisign`-style raw signature, base64).
* The verifying public key is embedded in `install.ps1` and in the agent.
* The agent applies a new config only if the signature verifies. An unsigned or badly signed config is
  written to a quarantine file and reported, never applied.
* Only **data** is signed (endpoint, tunnel IP, hub public key, SSH authorized key, feature flags).
  Never code, never a URL to fetch code from. Script updates come from GitHub releases and are
  checksum-pinned in the agent.

## What the installer does on the PC (all idempotent, all offline-capable except downloads)

1. Requires elevation. If not elevated, re-launches itself with `-Verb RunAs` and waits.
2. Installs the OpenSSH Server capability if missing.
3. Writes `C:\ProgramData\ssh\administrators_authorized_keys` with the operator's public key, UTF-8
   **without BOM**, and applies the OpenSSH ACL: inheritance removed, `SYSTEM` and `Administrators`
   full control, using the well-known SIDs `*S-1-5-18` and `*S-1-5-32-544` (locale independent).
4. Writes `C:\ProgramData\ssh\sshd_config`: `PubkeyAuthentication yes`, `PasswordAuthentication no`,
   `Match Group administrators` with `AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys`,
   plus `AllowTcpForwarding no`, `PermitTunnel no`, `GatewayPorts no`.
5. Sets `HKLM\SOFTWARE\OpenSSH\DefaultShell` to Windows PowerShell so an SSH session is not `cmd.exe`.
6. Sets `sshd` and `ssh-agent` to Automatic and starts them. Validates with `sshd.exe -t`.
7. Installs WireGuard (winget, else the pinned MSI URL), generates the client keypair **on the PC**,
   writes `C:\ProgramData\WireGuard\crowd.conf` with `AllowedIPs = 10.223.0.1/32` only, installs it as
   the `WireGuardTunnel$crowd` service with **Automatic** startup.
8. Enables Remote Desktop: `fDenyTSConnections = 0`, `UserAuthentication = 1` (NLA), and permits the
   `Remote Desktop` firewall group **restricted to `10.223.0.1`** via `RemoteAddress`. Skipped with a
   clear message on Windows Home, which cannot host RDP.
9. Installs Docker Desktop via winget when the machine supports it (Pro/Enterprise/Education, or Home
   with WSL2). Reports `unsupported` otherwise. Never fails the run for Docker.
10. Disables UAC (`EnableLUA = 0`) **only when `-DisableUAC` is passed**, and says so loudly.
    Default is UAC left on. The owner's explicit requirement is honoured by the documented command in
    `README.md`, which passes `-DisableUAC`.
11. Installs the hourly agent: `client/agent.ps1` copied to `C:\ProgramData\CrowdFleet\agent.ps1`, a
    `SYSTEM` scheduled task `CrowdFleet-Agent` running at startup and every hour.

## The agent (`client/agent.ps1`, hourly, as SYSTEM)

Each tick, in order:

1. Check the `WireGuardTunnel$crowd` service. If stopped, start it. If the last handshake is older
   than 5 minutes, restart the service.
2. **Re-resolve the endpoint.** WireGuard for Windows resolves the endpoint hostname once, at service
   start. If `crowd-fleet.fhijazi.com` moves, the tunnel is stuck. The agent resolves the hostname,
   compares it with the running peer's endpoint, and if they differ, sets the new endpoint with
   `wg set crowd peer <pubkey> endpoint <ip:port>`.
3. Re-apply the SSH and RDP firewall rules if they went missing.
4. Poll the config endpoint, verify the Ed25519 signature, and apply changed data (endpoint, tunnel
   IP, hub key, SSH authorized key). Quarantine on a bad signature.
5. Check the agent's own version against the pinned checksum in `client/agent.version.json`; if a newer
   release is available and its checksum matches the pinned value, replace itself.
6. Write a one-line JSON status to `C:\ProgramData\CrowdFleet\status.json` and a rotating log to
   `C:\ProgramData\CrowdFleet\agent.log`.

## Repository layout

| Path | What |
|---|---|
| `install.ps1` | The one-shot installer. Served at `https://crowd-fleet.fhijazi.com/install.ps1`. |
| `client/agent.ps1` | The hourly agent. Copied to the PC by the installer. |
| `client/agent.version.json` | Pinned checksum of the current agent release. |
| `hub/` | Server side: claim-code CLI, peer management, config signing, the `wg-crowd` nftables rules. |
| `docs/` | Operating notes: enrollment, revocation, troubleshooting. |
| `.github/workflows/` | Syntax checks for the PowerShell and the shell scripts. |

## What is deliberately NOT in this repo

* WireGuard private keys, SSH private keys, claim codes, or the config signing private key.
* Any device address assignment (those live in the hub's state).
* A script that disables UAC or the firewall by default without an explicit flag.
