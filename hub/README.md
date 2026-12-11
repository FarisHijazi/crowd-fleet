# hub: operator tooling (run on ftower)

`cf-device` enrols an owner-consented PC into the fleet's WireGuard tunnel and `cf-sign` signs releases.
Nothing here ever talks to arm-1's files directly: peer admission goes through the fleet's own
`SUPPORT_WG_PEERS` variable and its WireGuard role, which owns `/etc/wireguard/wg0.conf` and
`fleet_guard.nft`. A support peer can originate nothing on the hub — no sshd, no gost proxy, not even
ping — so the operator reaches the PC, never the other way around.

## One-time setup on ftower

```sh
git clone git@github.com:FarisHijazi/crowd-fleet.git ~/Projects/crowd-fleet
# signing key already exists at ~/.config/crowd-fleet/signing.pem (0600, RSA-2048)
# keep releases fresh + prune device files hourly:
systemctl --user enable --now crowd-fleet-sync.timer   # unit files below
```

`~/.config/systemd/user/crowd-fleet-sync.{service,timer}`:

```ini
# service
[Unit]
Description=crowd-fleet release sync and device-file prune
[Service]
Type=oneshot
WorkingDirectory=%h/Projects/crowd-fleet
ExecStart=/usr/bin/git pull --ff-only
ExecStart=%h/Projects/crowd-fleet/hub/cf-device prune
```
```ini
# timer
[Unit]
Description=hourly crowd-fleet sync
[Timer]
OnCalendar=hourly
Persistent=true
[Install]
WantedBy=timers.target
```

## Adding a PC

### (a) Prepare ahead — recommended, verifiable before you leave

```sh
hub/cf-device new grandma-pc        # prints the SUPPORT_WG_PEERS entry + the PC one-liner
# more PCs...
hub/cf-device apply grandma-pc --run   # ONE deploy per batch; restarts wg0 on arm-1 briefly
```

Paste each PC's `-Blob` one-liner (printed by `new`) into an **elevated** PowerShell on the PC. It runs
unattended: one UAC prompt, then OpenSSH key-only, WireGuard (Automatic), RDP, Docker, firewall scoped to
the hub, and the hourly agent. The tunnel is up during the install, so verify from ftower before leaving:

```sh
ssh -J debian@84.13.147.220 <windows-user>@10.222.0.<octet> hostname
```

### (b) The setup page — nothing to carry

On the PC open https://farishijazi.com/crowd-fleet/, fill in name and number, copy, and paste into an
elevated PowerShell. The copied line (Chocolatey's format, so it works on stock Windows PowerShell 5.1):

```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force; [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor 3072; & ([scriptblock]::Create((New-Object System.Net.WebClient).DownloadString('https://farishijazi.github.io/crowd-fleet/install.ps1'))) -Name grandma-pc -Octet 101
```

The PC generates its own keypair, completes the whole install, prints the
`name:public_key:octet` entry and copies it to the clipboard. Then on ftower:

```sh
hub/cf-device adopt grandma-pc <public_key> 102 --run
```

The hourly agent brings the tunnel up by itself (endpoint re-resolve + service repair every boot/hour).
Until `adopt` runs, the PC shows a handshake age of `never` — that is the expected state, and the agent
deliberately does not restart-loop on it.

Every `--run` restarts `wg0` on arm-1 and briefly drops every fleet tunnel (WhatsApp sessions reconnect;
they have done so in past fleet deploys). Batch new PCs into one `--run`.

## Reaching RDP

RDP (Pro editions) is reachable only from `10.222.0.1`. From your laptop, tunnel through ftower:

```sh
ssh -N -L 13389:10.222.0.<octet>:3389 ftower    # then RDP to localhost:13389
```

## Revoking a PC

```sh
hub/cf-device remove grandma-pc          # edits env + generated config, prints the deploy command
hub/cf-device remove grandma-pc --run    # runs the tagged WireGuard deploy now
```

Emergency (peer still connected until the deploy): run **by hand on arm-1**,
`wg set wg0 peer <public-key> remove`. The next fleet deploy converges regardless. A removed device's
**name stays reserved** in the ledger (a revoked PC cannot be re-enrolled under its old name); its octet
returns to the pool.

## Releases

Edit `client/config.json` (hub endpoint/keys, authorized keys, feature flags) or `client/agent.ps1`,
bump `version` for config changes, then:

```sh
hub/cf-sign                 # signs both artifacts, verifies with the public key, prints sha256s
scripts/verify-release.sh   # what CI runs: public key only, fails on any unsigned change
git add client/ && git commit && git push
```

PCs pull the signed artifacts hourly (GitHub Pages first, raw.githubusercontent.com fallback) and apply
them only if the RSA signature over the exact bytes verifies. An invalid signature is quarantined, never
applied. Signing never happens on this repo's CI: the private key exists only on ftower.

## Prove the isolation (from an onboarded PC)

```powershell
Test-NetConnection 10.222.0.1 -Port 22      # must FAIL (TcpTestSucceeded: False)
Test-NetConnection 10.222.0.1 -Port 3130    # must FAIL
Test-NetConnection 10.222.0.1 -Port 3389    # must FAIL
Test-NetConnection 10.222.0.254             # must FAIL (fleet lab peer)
```

On the hub: `wg show wg0` lists the peer with `allowed ips: 10.222.0.x/32`; the fleet's
`fleet_guard` input chain drops everything the peer originates (`ct state established,related` carries
only replies to the hub's own connections).

## What this does NOT protect

* A **fully compromised PC** is trusted for its own tunnel: it holds a valid peer key, and the agent runs
  as SYSTEM on it. Isolation limits blast radius; it does not clean machines.
* Release authenticity depends on **this GitHub repo + the signing key on ftower**. A hostile commit to
  both would be signed. Review `client/` changes like any supply-chain surface.
* A **device file** (`d/<id>.json`, or a `-Blob` one-liner) is a secret until used and pruned; anyone
  holding it can connect as that peer (originating nothing). `hub/cf-device prune` deletes files older
  than 24 h; the hourly timer runs it.
* `list --live` SSHes to arm-1 read-only; everything else stays on ftower.
