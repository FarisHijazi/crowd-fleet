# crowd-fleet

Non-interactive Windows onboarding for owner-consented family/friend PCs, reached over an **isolated**
WireGuard tunnel on the Oracle fleet hub, with an hourly self-heal agent that applies **RSA-signed**
updates. The public repo holds no secrets.

## The setup command

Open https://farishijazi.com/crowd-fleet/ on the PC: it validates the name and number and copies the
command below with them filled in. On the target Windows 10/11 PC, in an **elevated** PowerShell (Run as administrator) — the owner's
consent for this PC:

```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force; [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor 3072; & ([scriptblock]::Create((New-Object System.Net.WebClient).DownloadString('https://farishijazi.github.io/crowd-fleet/install.ps1'))) -Name grandma-pc -Octet 101
```

One UAC prompt, then fully unattended. It installs, idempotently:

1. **OpenSSH Server** — key-only (`PasswordAuthentication no`), keys written to
   `administrators_authorized_keys` with the ACL OpenSSH requires, PowerShell as the default shell,
   `sshd` + `ssh-agent` on Automatic.
2. **WireGuard** — winget, else the publisher-verified pinned MSI. A tunnel service
   `WireGuardTunnel$crowd` on Automatic, `AllowedIPs = 10.222.0.1/32` only (never a full tunnel, never
   their DNS).
3. **Remote Desktop** (Pro editions; Home is skipped with a notice) with NLA, firewall-restricted to the
   hub.
4. **Docker Desktop** when the edition supports it; a Docker failure never fails the install.
5. **Firewall stays ON** — two new rules admit TCP 22 and 3389 **only from `10.222.0.1`**; the broad
   OpenSSH rules are disabled. `-DisableUAC` / `-DisableFirewall` exist as explicit opt-outs and log
   loudly when used; neither is needed for remote access.
6. **The agent** (`client/agent.ps1`) as a SYSTEM scheduled task: at startup (retrying for 30 min while
   Wi-Fi comes up) and hourly. It repairs the tunnel service, re-resolves the hub endpoint (WireGuard on
   Windows resolves it only at service start), restores the firewall rules, applies signed config
   changes, and updates itself — each step only after the RSA signature over the exact bytes verifies,
   with failures quarantined on disk rather than applied.

It then prints the `name:public_key:octet` entry (and copies it to the clipboard). Finish on ftower:

```sh
hub/cf-device adopt grandma-pc <public_key> 102 --run
```

Reboot test that matters: power-cycle the PC, leave it at the login screen, let Wi-Fi connect late —
the agent's startup retries bring the tunnel up and SSH works with nobody signed in.

## Reaching the PC

```sh
# from ftower (the OCI key lives there):
ssh -J debian@84.13.147.220 <windows-user>@10.222.0.<octet>
# RDP from a laptop:
ssh -N -L 13389:10.222.0.<octet>:3389 ftower    # then RDP to localhost:13389
```

## Why this is isolated

Peers live in the fleet's `SUPPORT_WG_PEERS` class ([docs/DESIGN.md](docs/DESIGN.md)): one `/32` each on
the existing `wg0` (UDP 51820, endpoint `crowd-fleet.fhijazi.com`), peered on arm-1 only. The hub has
`ip_forward = 0` and drops everything a support peer originates, so a compromised PC can reach
**nothing**: not the hub's sshd, not the gost proxies, not other peers, not the fleet or its LAN. The
operator's connections go out from the hub; only replies come back. Revoking a PC is one entry out of
`SUPPORT_WG_PEERS` and a tagged deploy.

## Repository layout

| Path | What |
|---|---|
| `install.ps1` | The one-shot installer (PC side). |
| `client/agent.ps1`, `client/*.sig` | The hourly agent and its signatures. |
| `client/config.json` | Signed fleet-wide config (hub keys, authorized keys, features). |
| `client/signing-public-key.json` | RSA public key embedded in installer and agent. |
| `client/tests/`, `hub/tests/` | Offline test suites (pwsh on Linux; stubbed bash). |
| `hub/cf-device` | Enrol/adopt/list/remove/prune PCs; applies peers via the fleet repo. |
| `hub/cf-sign` | Signs releases with the ftower-only private key. |
| `scripts/verify-release.sh` | Public-key verification (what CI runs). |
| `docs/DESIGN.md` | The design contract. |
| `hub/README.md` | Operator runbook (ftower setup, both onboarding flows, revocation). |

## Status / honesty

- Verified on this box: PowerShell parse checks, 73 client logic checks, 16 hub checks (stubbed `wg`,
  `ansible-playbook`, no live host), release-signature round trip, live hub state (`wg show` on arm-1),
  RustDesk flags against official docs.
- **Not yet verified on real Windows hardware**: MSI/winget installs, services, ACLs, the scheduled task,
  the late-Wi-Fi boot test, RDP, Docker. The first on-site visit must run the boot test above and the
  isolation probes in `hub/README.md` before relying on it.
- Hub admission needs the fleet pin to include cloud-fleet PR 3 (`SUPPORT_WG_PEERS`); `cf-device apply`
  refuses an older pin instead of leaving a peer permanently unconnected.
