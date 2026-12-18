# Homelab security hardening (Synology + Mint)

The absolute basics for a small homelab: an older Synology NAS and a mini PC running Linux Mint

## Run the audit first

`audit.sh` checks the Linux machine and, over the network, the NAS, the router and any other devices you name. It works on Debian, Ubuntu, Linux Mint and similar systems. It prints a short numbered list of what to fix. Each item gives the menu route and, where it is safe, the terminal command (in blue). It saves a copy of the report to your home folder.

1. Copy `audit.sh` onto the Linux machine (USB stick, email, or clone this repo).
2. Open a terminal in the same folder and run: `sudo bash audit.sh`
3. Answer the questions. It looks for the NAS on its own, and pressing Enter accepts a suggestion.
4. At the end it offers to run the fixes for you, one at a time. You see each command first. Type `y` to run it, or press Enter to skip. Nothing changes unless you say yes. Afterwards it can check again to confirm.

The firewall fix allows your home network (and Docker and VPN traffic) before it switches the firewall on. The SSH fixes are only offered once a login key is set up. If you are connected over SSH, risky fixes ask you to type `yes` in full.

To skip the questions: `sudo bash audit.sh <NAS address> [<other address> ...]`. For a few extra checks (router UPnP, SMB1), first run: `sudo apt install nmap miniupnpc`.

Some items can only be checked by hand. The report lists those at the end, and the sections below cover everything.

## First: what is already exposed?

- Log into the router and list every port forward. Write them down or screenshot them before changing anything.
- Check what the internet can see: look up the public IP on shodan.io, or test from a phone on mobile data.
- List every account on the NAS and the Linux box, and every running service and container.

## Everywhere

- Turn on 2FA for every service, internal-only ones included. That covers DSM, the router, Portainer, Grafana, Uptime Kuma and any other admin UI. "Only reachable on the LAN" is no protection once something inside is compromised. 2FA is what stops an intruder moving from the first box to the rest.
- Use a unique password per service, kept in a password manager.

## Router

- Update the firmware and change the default admin password
- Disable UPnP so devices cannot open ports on their own
- Remove every port forward except the VPN port
- Turn off remote admin from the WAN

## Synology

- Update DSM manually to the latest version for the model. Check whether the model is end-of-life. If it is, it gets no more fixes and must stay LAN-only.
- Disable QuickConnect in Control Panel > External Access
- Disable router auto-configuration in External Access, and close any external ports
- Disable or uninstall the OAuth Service
- Turn on Auto Block (Security > Protection) with a static allowlist for LAN and VPN subnets
- Turn on 2FA for every account, even though DSM is internal-only. Disable the built-in `admin` and `guest` accounts.
- Disable HTTP compression and HTTP/2 (Security > Advanced)
- Turn on HTTPS only, with the HTTP to HTTPS redirect
- Turn on the firewall with default deny, allowing only the LAN and VPN subnets
- Disable SSH, Telnet and SMB1 unless needed. Set the minimum SMB version to SMB2.
- Uninstall packages nobody uses
- Run Security Advisor, fix what it flags, and schedule it monthly
- Set up email or push notifications for login failures, updates and disk health
- Turn on Btrfs snapshots (immutable if the DSM version supports it), this is your ransomware recovery

## Mint mini PC

- **Updates**: enable automatic updates in Update Manager > Preferences > Automation, or install `unattended-upgrades`. Reboot regularly for kernel updates
- **Update checks**: run a scheduled job that alerts when packages are pending or a reboot is needed
- **Docker image updates**: run Diun in notify-only mode. Pin image versions and update them on purpose. Install and configure WUD.
- **Observability and alerting**: Uptime Kuma for uptime, ntfy (or email) for alerts, plus disk, SMART and container health checks. If nobody sees an alert, it might as well not exist.
- **CrowdSec**: run the engine plus a bouncer on the reverse proxy (Traefik, Caddy or NPM)
- **SSH**:
  - Key-based auth only: `PasswordAuthentication no` and `PermitRootLogin no`
  - Reachable only from the VPN subnet
- **VPN**: good ol' WireGuard (I use wg-easy) or Headscale/Tailscale, Netbird etc. This is the only way in for admin.
- **Exposure**:
  - Only essential services are public, through the reverse proxy with TLS.
  - Everything else sits behind the VPN or an auth layer (I use TinyAuth + PocketID, the latter using a mix of user/pass/2FA or passkeys)
- **Firewall**: UFW with default deny inbound. Watch out: Docker-published ports bypass UFW. Bind them to `127.0.0.1` or route them only through the proxy.
- **Containers**:
  - Change default passwords
  - Keep secrets in `.env`, not in compose files
  - Delete containers that are no longer used
- **Accounts**: one non-root user with sudo, a strong password, and no shared logins
- **Backups**: 3-2-1, meaning three copies on two kinds of storage with one off-site. The NAS counts as one copy, not the backup. Test a restore at least once.
- **BIOS/firmware**: update it once and set a BIOS password

## Ongoing

- Monthly: review alerts, pending updates, Auto Block and CrowdSec decisions, and router port forwards.
- Keep a one-page note of what runs where, what is exposed and how to get in. Store it somewhere other than the homelab.
