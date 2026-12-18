#!/usr/bin/env bash
# Homelab security audit for a Debian-family Linux machine (Debian, Ubuntu,
# Linux Mint and similar).
#
# Looks first, changes nothing on its own. Prints a short numbered list of
# what is missing or misconfigured, each with the menu route and, where it
# is safe, the terminal command. At the end it offers to run those commands
# one by one: you see each command first and choose y or Enter (skip).
# A copy of the report is saved to your home folder.
#
# Usage:
#   sudo bash audit.sh
#       Asks which other devices to check (NAS, router, others), then runs.
#   sudo bash audit.sh NAS_ADDRESS [OTHER_ADDRESS ...]
#       Skips those questions: checks this machine, the NAS, and the others.
#
# Optional extras for a few more checks: sudo apt install nmap miniupnpc

# Re-run under bash if started with sh.
if [ -z "${BASH_VERSION:-}" ]; then exec bash "$0" "$@"; fi
set -u

if [ "$(id -u)" -ne 0 ]; then
  echo "This needs admin rights to read some settings. Asking for your password..."
  exec sudo bash "$0" "$@"
fi

# Findings. Parallel arrays, one entry per finding.
I_LEVEL=()   # fix | check
I_TEXT=()    # first line = the finding; further lines = list items
I_HINT=()    # menu route / what to do
I_CMD=()     # terminal commands, one per line, run as root ("" = none)
I_WARN=()    # shown before running; over SSH the user must type "yes"
I_FLAGS=()   # words: last (run after the others), norun (show only)
PASSED=0
MISSING_TOOLS=()
NAS=""
DEVICES=()   # entries: "address|label"

add()   { I_LEVEL+=("$1"); I_TEXT+=("$2"); I_HINT+=("$3"); I_CMD+=("${4:-}"); I_WARN+=("${5:-}"); I_FLAGS+=("${6:-}"); }
fix()   { add fix "$@"; }
check() { add check "$@"; }
ok()    { PASSED=$((PASSED + 1)); }
have()  { command -v "$1" >/dev/null 2>&1; }
bullets() { sed 's/^/- /'; }
service_active() { systemctl is-active --quiet "$1" 2>/dev/null; }
pkg_installed()  { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'install ok installed'; }

# Addresses go into a bash -c string below, so only allow safe characters.
valid_addr() { [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9.:-]*$ ]]; }
tcp_open()   { timeout "${3:-3}" bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null; }
reachable()  {
  ping -c1 -W2 "$1" >/dev/null 2>&1 || tcp_open "$1" 80 2 || tcp_open "$1" 443 2 \
    || tcp_open "$1" 5000 2 || tcp_open "$1" 5001 2 || tcp_open "$1" 22 2
}

# --------------------------------------------- are we connected over SSH?
# sudo drops SSH_CONNECTION, so walk up the process tree to find sshd, then
# ask ss which address that connection comes from.
SSH_CLIENT_IP=""
SSH_SERVER_PORT=""
OVER_SSH=0
p=$$
while [ -n "$p" ] && [ "$p" -gt 1 ]; do
  case "$(cat "/proc/$p/comm" 2>/dev/null)" in
    sshd|sshd-session)
      OVER_SSH=1
      conn=$(ss -Htnp 2>/dev/null | grep "pid=$p," | head -1)
      if [ -n "$conn" ]; then
        local_addr=$(awk '{ print $4 }' <<<"$conn"); peer=$(awk '{ print $5 }' <<<"$conn")
        SSH_SERVER_PORT="${local_addr##*:}"
        peer="${peer%:*}"; peer="${peer#[}"; peer="${peer%]}"; peer="${peer#::ffff:}"
        valid_addr "$peer" && SSH_CLIENT_IP="$peer"
        break
      fi
      ;;
  esac
  p=$(ps -o ppid= -p "$p" 2>/dev/null | tr -d ' ')
done

# Look for a Synology on the local /24: anything answering on DSM's ports
# whose web page mentions Synology/DSM.
find_synology() {
  local src base i f ip tmp found=()
  src=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "src") { print $(i + 1); exit } }')
  [ -z "$src" ] && return
  base="${src%.*}"
  tmp=$(mktemp -d)
  for i in $(seq 1 254); do
    ( { tcp_open "$base.$i" 5000 1 || tcp_open "$base.$i" 5001 1; } && touch "$tmp/$base.$i" ) &
  done
  wait
  for f in "$tmp"/*; do
    [ -e "$f" ] || continue
    ip=$(basename "$f")
    if ! have curl \
       || { curl -skL -m 4 "http://$ip:5000/"; curl -sk -m 4 "https://$ip:5001/"; } 2>/dev/null \
            | grep -qiE 'synology|webman|dsm'; then
      found+=("$ip")
    fi
  done
  rm -rf "$tmp"
  echo "${found[*]}"
}

# Ask for an address until it is valid and reachable. Prints it, or nothing
# if the user skips. $1 = prompt, $2 = default used when Enter is pressed.
ask_addr() {
  local prompt="$1" default="${2:-}" reply
  while :; do
    read -r -p "$prompt" reply </dev/tty
    reply="${reply// /}"
    [ -z "$reply" ] && reply="$default"
    if [ -z "$reply" ] || [ "$reply" = "skip" ]; then return; fi
    if ! valid_addr "$reply"; then
      echo "  That does not look like an address. It should look like 192.168.1.20." >&2
      continue
    fi
    echo "  Checking $reply..." >&2
    if reachable "$reply"; then
      echo "$reply"
      return
    fi
    echo "  Could not reach $reply. Check the address and try again, or type 'skip'." >&2
  done
}

guide() {
  local found first addr gw reply
  echo
  echo "This checks this computer for common security gaps. It changes nothing"
  echo "unless you say so at the end. It can also check your NAS and other"
  echo "devices over the network. A few quick questions first."
  echo "Press Enter to accept a suggestion."
  echo
  echo "STEP 1 of 2: your Synology NAS"
  echo "  Looking for it on the network (a few seconds)..."
  found=$(find_synology)
  if [ -n "$found" ]; then
    first="${found%% *}"
    echo "  Found a Synology at: ${found// /, }"
    NAS=$(ask_addr "  Press Enter to check $first, type a different address, or type 'skip': " "$first")
  else
    echo "  Could not find it automatically. Its address looks like 192.168.1.20."
    echo "  You can find it in your router's list of connected devices,"
    echo "  or with the Synology Assistant app."
    NAS=$(ask_addr "  Type the NAS address, or press Enter to skip: ")
  fi
  if [ -n "$NAS" ]; then echo "  OK: will check the NAS at $NAS."; else echo "  Skipping the NAS."; fi

  echo
  echo "STEP 2 of 2: other devices (optional)"
  echo "  Checks each one for old, unsafe ways in: Telnet, FTP, unencrypted web pages, SMB1."
  gw=$(ip -4 route show default 2>/dev/null | awk '{ print $3; exit }')
  if [ -n "$gw" ]; then
    read -r -p "  Your router is at $gw. Check it too? [Y/n] " reply </dev/tty
    case "$reply" in
      n|N|no|No|NO) echo "  Skipping the router." ;;
      *) DEVICES+=("$gw|router"); echo "  OK: will check the router at $gw." ;;
    esac
  fi
  while :; do
    addr=$(ask_addr "  Another device to check (a second server, a printer...)? Type its address, or press Enter when done: ")
    [ -z "$addr" ] && break
    DEVICES+=("$addr|device")
    echo "  OK: added $addr."
  done
  echo
}

if [ "${AUDIT_RERUN:-0}" = "1" ]; then
  # Re-run after fixes: reuse the targets from the first run.
  NAS="${AUDIT_NAS:-}"
  [ -n "$NAS" ] && ! valid_addr "$NAS" && NAS=""
  for d in ${AUDIT_DEVICES:-}; do
    valid_addr "${d%%|*}" && DEVICES+=("$d")
  done
elif [ "$#" -gt 0 ]; then
  for a in "$@"; do
    if ! valid_addr "$a"; then
      echo "That does not look like an address: $a"
      echo "Example: sudo bash audit.sh 192.168.1.20"
      exit 2
    fi
  done
  NAS="$1"
  shift
  for a in "$@"; do DEVICES+=("$a|device"); done
elif [ -t 0 ]; then
  guide
fi

DOCKER=0
CONTAINERS=""
if have docker && docker info >/dev/null 2>&1; then
  DOCKER=1
  CONTAINERS=$(docker ps --format '{{.Names}} {{.Image}}' 2>/dev/null)
fi
container_match() { [ -n "$CONTAINERS" ] && grep -Eiq "$1" <<<"$CONTAINERS"; }

UFW_ACTIVE=0
if have ufw && ufw status 2>/dev/null | grep -q '^Status: active'; then UFW_ACTIVE=1; fi

# What system is this, and which desktop tools does it have? Hints name a
# GUI tool only when it is installed; otherwise they stay generic.
OS_PRETTY="Linux"; OS_NAME="Linux"; codename=""
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  OS_PRETTY="${PRETTY_NAME:-Linux}"; OS_NAME="${NAME:-Linux}"
  codename="${UBUNTU_CODENAME:-${DEBIAN_CODENAME:-${VERSION_CODENAME:-}}}"
fi
first_tool() {   # args: "command:Label" ...; prints the label of the first installed one
  local pair
  for pair in "$@"; do have "${pair%%:*}" && { printf '%s' "${pair#*:}"; return; }; done
}
UPDATER=$(first_tool "mintupdate:Update Manager" "update-manager:Software Updater" \
                     "gnome-software:Software" "plasma-discover:Discover")
STORE=$(first_tool "mintinstall:Software Manager" "gnome-software:Software" \
                   "plasma-discover:Discover" "synaptic:Synaptic")
install_hint() {   # $1 package names
  if [ -n "$STORE" ]; then echo "Install $1 from $STORE."; else echo "Install the package(s): $1."; fi
}

SSH_WARN="You are connected over SSH: keep this window open, and check that a new SSH login works before you close it."

echo "Checking, this takes a few seconds..."

# ---------------------------------------------------------------- OS support
if [ -r /etc/os-release ]; then
  case "$codename" in
    trusty)   eol=2019-04 ;;
    xenial)   eol=2021-04 ;;
    bionic)   eol=2023-04 ;;
    focal)    eol=2025-04 ;;
    jammy)    eol=2027-04 ;;
    noble)    eol=2029-04 ;;
    resolute) eol=2031-04 ;;
    stretch)  eol=2022-06 ;;
    buster)   eol=2024-06 ;;
    bullseye) eol=2026-08 ;;
    bookworm) eol=2028-06 ;;
    trixie)   eol=2030-06 ;;
    *)        eol="" ;;
  esac
  now=$(date +%Y-%m)
  soon=$(date -d '+6 months' +%Y-%m)
  upgrade_cmd=""
  if have mintupgrade; then upgrade_cmd="mintupgrade"
  elif have do-release-upgrade; then upgrade_cmd="do-release-upgrade"
  fi
  if [ -z "$eol" ]; then
    check "Could not tell whether $OS_PRETTY still gets security fixes." \
          "Check on the $OS_NAME website that this release is still supported."
  elif [[ ! "$eol" > "$now" ]]; then
    fix "$OS_PRETTY no longer gets security fixes (support ended $eol)." \
        "Upgrade to a current $OS_NAME release. Back up first, and follow the official $OS_NAME upgrade guide." \
        "$upgrade_cmd" "" "norun"
  elif [[ ! "$eol" > "$soon" ]]; then
    check "$OS_PRETTY stops getting security fixes in $eol." \
          "Plan the upgrade to the next $OS_NAME release." \
          "$upgrade_cmd" "" "norun"
  else
    ok
  fi
fi

# ------------------------------------------------------------------- Updates
UPDATE_WARN=""
[ "$OVER_SSH" -eq 1 ] && UPDATE_WARN="You are connected over SSH. If the connection drops during the update, the update can break. Safer: run this at the machine itself."

if have apt-get; then
  # Newest of: apt's success stamp, or any downloaded package index.
  last=$(stat -c %Y /var/lib/apt/periodic/update-success-stamp /var/lib/apt/lists/*Release 2>/dev/null \
    | sort -n | tail -1)
  last="${last:-0}"
  age_days=$(( ($(date +%s) - last) / 86400 ))
  if [ -n "$UPDATER" ]; then
    refresh_hint="Open $UPDATER and check for updates. Then turn on automatic updates (item below)."
    install_upd_hint="Install them in $UPDATER."
  else
    refresh_hint="Check for updates with the command below. Then turn on automatic updates (item below)."
    install_upd_hint="Install them with the commands below."
  fi
  if [ "$last" -eq 0 ]; then
    fix "This computer has never checked for updates." "$refresh_hint" "apt update"
  elif [ "$age_days" -gt 7 ]; then
    fix "The list of available updates was last refreshed $age_days days ago." "$refresh_hint" "apt update"
  else
    ok
  fi

  sim=$(LC_ALL=C apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null)
  total=$(grep -c '^Inst ' <<<"$sim")
  sec=$(grep '^Inst ' <<<"$sim" | grep -ci 'security')
  if [ "$sec" -gt 0 ]; then
    fix "$sec security updates are waiting to be installed ($total updates in total)." \
        "$install_upd_hint" \
        "apt update"$'\n'"apt -y upgrade" "$UPDATE_WARN"
  elif [ "$total" -gt 0 ]; then
    check "$total updates are waiting to be installed." \
          "$install_upd_hint" \
          "apt update"$'\n'"apt -y upgrade" "$UPDATE_WARN"
  else
    ok
  fi
fi

if [ -f /var/run/reboot-required ]; then
  reboot_warn="The computer restarts straight away and this script stops."
  [ "$OVER_SSH" -eq 1 ] && reboot_warn="$reboot_warn You will be disconnected. Reconnect in a few minutes."
  fix "The computer needs a restart to finish installing updates." \
      "Restart it." \
      "reboot" "$reboot_warn" "last"
else
  ok
fi

auto=0
if systemctl is-enabled --quiet mintupdate-automation-upgrade.timer 2>/dev/null \
   || [ -e /var/lib/linuxmint/mintupdate-automatic-upgrades.enabled ]; then
  auto=1
fi
# The effective value (the last apt.conf.d file wins). Valid "on" values are
# "always", a number of days above 0, or an interval such as "12h" or "1d".
uu_val=""
eval "$(apt-config shell uu_val APT::Periodic::Unattended-Upgrade 2>/dev/null)"
uu_timer=$(systemctl is-enabled apt-daily-upgrade.timer 2>/dev/null)
if pkg_installed unattended-upgrades \
   && [[ "$uu_val" == always || "$uu_val" =~ ^0*[1-9][0-9]*[smhd]?$ ]] \
   && [ "$uu_timer" != disabled ] && [ "$uu_timer" != masked ]; then
  auto=1
fi
if [ "$auto" -eq 1 ]; then
  ok
elif have mintupdate-automation; then
  fix "Updates are not installed automatically." \
      "Update Manager > Edit > Preferences > Automation > turn on automatic updates." \
      "mintupdate-automation upgrade enable"
else
  if [ "$UPDATER" = "Software Updater" ]; then
    auto_hint="Software Updater > Settings > Updates > security updates: Download and install automatically."
  else
    auto_hint="Switch on automatic security updates (the unattended-upgrades package)."
  fi
  fix "Updates are not installed automatically." \
      "$auto_hint" \
      "apt -y install unattended-upgrades"$'\n'"echo unattended-upgrades unattended-upgrades/enable_auto_updates boolean true | debconf-set-selections"$'\n'"dpkg-reconfigure -f noninteractive unattended-upgrades"
fi

# ------------------------------------------------------------------ Firewall
# Build ufw commands that keep everything in use working: the home network,
# Docker networks (a VPN in a container reaches this machine from there),
# VPN interfaces, web/VPN ports served directly, and this SSH session.
lan_subnets() {
  ip -4 route show proto kernel scope link 2>/dev/null \
    | awk '$2 == "dev" && $3 !~ /^(docker|br-|veth|virbr|wg|tailscale|lo|zt|tun)/ { print $1 }' | sort -u
}
fw_cmds() {
  local c s i port lans
  lans=$(lan_subnets)
  [ -z "$lans" ] && return 1
  c="ufw default deny incoming"$'\n'"ufw default allow outgoing"
  for s in $lans; do c+=$'\n'"ufw allow from $s"; done
  [ "$DOCKER" -eq 1 ] && c+=$'\n'"ufw allow from 172.16.0.0/12"
  for i in $(ip -o link show type wireguard 2>/dev/null | awk -F': ' '{ sub(/@.*/, "", $2); print $2 }'); do
    c+=$'\n'"ufw allow in on $i"
  done
  ip link show tailscale0 >/dev/null 2>&1 && c+=$'\n'"ufw allow in on tailscale0"
  for port in $(ss -Htlnp 2>/dev/null | grep -v docker-proxy | awk '{ print $4 }' \
                | grep -vE '^(127\.|\[::1\])' | grep -oE '[0-9]+$' | grep -xE '80|443' | sort -u); do
    c+=$'\n'"ufw allow $port/tcp"
  done
  if have wg; then
    for port in $(wg show all listen-port 2>/dev/null | awk '{ print $2 }' | sort -u); do
      c+=$'\n'"ufw allow $port/udp"
    done
  fi
  if [ -n "$SSH_CLIENT_IP" ] && [ -n "$SSH_SERVER_PORT" ]; then
    c+=$'\n'"ufw allow from $SSH_CLIENT_IP to any port $SSH_SERVER_PORT proto tcp"
  fi
  c+=$'\n'"ufw --force enable"
  printf '%s' "$c"
}
fw_warn="Devices on your home network ($(lan_subnets | paste -sd' ' -)) can still connect. Connections from anywhere else are blocked. If something stops working, run: sudo ufw disable"
[ "$OVER_SSH" -eq 1 ] && fw_warn="$fw_warn. $SSH_WARN"

if have gufw; then
  fw_on_hint="Switch it on in Firewall Configuration (gufw), allowing your home network first."
  fw_deny_hint="Firewall Configuration (gufw) > Incoming: Deny, after allowing your home network."
else
  fw_on_hint="Allow your home network first, then switch the firewall on (commands below)."
  fw_deny_hint="Allow your home network first, then set incoming connections to deny (commands below)."
fi
if ! have ufw; then
  fix "No firewall (ufw) is installed." \
      "$(install_hint ufw) Then run this again." \
      "apt -y install ufw"
elif [ "$UFW_ACTIVE" -eq 0 ]; then
  if cmds=$(fw_cmds); then
    fix "The firewall is switched off." "$fw_on_hint" "$cmds" "$fw_warn"
  else
    fix "The firewall is switched off." "$fw_on_hint"
  fi
elif ufw status verbose 2>/dev/null | grep -Eq '(deny|reject) \(incoming\)'; then
  ok
else
  if cmds=$(fw_cmds); then
    fix "The firewall is on but lets everything in by default." "$fw_deny_hint" "$cmds" "$fw_warn"
  else
    fix "The firewall is on but lets everything in by default." "$fw_deny_hint"
  fi
fi

# ----------------------------------------------------------------------- SSH
if have sshd && { service_active ssh || service_active sshd; }; then
  cfg=$(sshd -T 2>/dev/null)
  if [ -z "$cfg" ]; then
    check "Could not read the SSH server settings." \
          "Run 'sudo sshd -t' to see why."
  else
    val() { awk -v k="$1" '$1 == k { print $2; exit }' <<<"$cfg"; }

    # Settings go into a drop-in file, which wins over sshd_config.
    dropins=0
    grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d' /etc/ssh/sshd_config 2>/dev/null && dropins=1
    has_keys=0
    for h in /root /home/*; do [ -s "$h/.ssh/authorized_keys" ] && has_keys=1; done
    ssh_cmd() {   # $1 setting line, $2 drop-in file name
      local f="/etc/ssh/sshd_config.d/$2"
      printf '%s' "echo $1 > $f"$'\n'"sshd -t || { rm -f $f; exit 1; }"$'\n'"systemctl try-reload-or-restart ssh || systemctl try-reload-or-restart sshd"
    }
    ssh_warn="Existing sessions stay open."
    [ "$OVER_SSH" -eq 1 ] && ssh_warn="$SSH_WARN"
    nokey_hint="First set up key login: on your other computer run 'ssh-keygen', then 'ssh-copy-id YOURNAME@this-computer'. Then run this again."

    if [ "$(val passwordauthentication)" = "yes" ]; then
      if [ "$has_keys" -eq 0 ]; then
        fix "SSH accepts passwords, and no login key is set up yet." "$nokey_hint"
      elif [ "$dropins" -eq 1 ]; then
        fix "SSH accepts passwords (it should accept keys only)." \
            "Set 'PasswordAuthentication no' in /etc/ssh/sshd_config." \
            "$(ssh_cmd "PasswordAuthentication no" 00-audit-no-passwords.conf)" "$ssh_warn"
      else
        fix "SSH accepts passwords (it should accept keys only)." \
            "Set 'PasswordAuthentication no' in /etc/ssh/sshd_config, then restart SSH."
      fi
    else
      ok
    fi

    kbd=$(val kbdinteractiveauthentication)
    [ -z "$kbd" ] && kbd=$(val challengeresponseauthentication)
    if [ "$kbd" = "yes" ] && [ "$(val usepam)" = "yes" ]; then
      if [ "$has_keys" -eq 0 ]; then
        fix "SSH accepts passwords through its 'keyboard-interactive' login." "$nokey_hint"
      elif [ "$dropins" -eq 1 ]; then
        fix "SSH accepts passwords through its 'keyboard-interactive' login." \
            "Set 'KbdInteractiveAuthentication no' in /etc/ssh/sshd_config." \
            "$(ssh_cmd "KbdInteractiveAuthentication no" 00-audit-no-kbd.conf)" "$ssh_warn"
      else
        fix "SSH accepts passwords through its 'keyboard-interactive' login." \
            "Set 'KbdInteractiveAuthentication no' in /etc/ssh/sshd_config, then restart SSH."
      fi
    else
      ok
    fi

    if [ "$(val permitrootlogin)" = "yes" ]; then
      if [ "$dropins" -eq 1 ]; then
        fix "SSH allows logging in directly as root." \
            "Set 'PermitRootLogin no' in /etc/ssh/sshd_config." \
            "$(ssh_cmd "PermitRootLogin no" 00-audit-no-root.conf)" \
            "Make sure you can log in as your normal user first. $ssh_warn"
      else
        fix "SSH allows logging in directly as root." \
            "Set 'PermitRootLogin no' in /etc/ssh/sshd_config, then restart SSH."
      fi
    else
      ok
    fi

    port=$(val port)
    if [ "$UFW_ACTIVE" -eq 1 ]; then
      if ufw status 2>/dev/null | grep -Eq "^(${port}(/tcp)?|OpenSSH)[[:space:]]+ALLOW([[:space:]]+IN)?[[:space:]]+Anywhere"; then
        check "SSH (port $port) can be reached by every device on the network." \
              "Allow it only from the VPN, then remove the 'Anywhere' rule (fill in your VPN's subnet):" \
              "ufw allow from VPN-SUBNET to any port $port proto tcp"$'\n'"ufw delete allow $port/tcp" "" "norun"
      else
        ok
      fi
    fi
  fi
else
  ok  # no SSH server running
fi

# ------------------------------------------------- Programs open to network
if have ss; then
  listening=$(ss -Htlnp 2>/dev/null | awk '
    {
      addr = $4; n = split(addr, a, ":"); port = a[n]
      host = substr(addr, 1, length(addr) - length(port) - 1)
      name = "?"
      if (match($0, /users:\(\("[^"]+"/)) name = substr($0, RSTART + 9, RLENGTH - 10)
      if (host ~ /^(127\.|\[::1\]|::1)/) next
      if (name == "docker-proxy" || name == "sshd") next
      print name " " port
    }' | sort -u -k1,1 -k2,2n \
    | awk '{ p[$1] = p[$1] (p[$1] ? ", " : "") $2; c[$1]++ }
           END { for (n in p) print n " (port" (c[n] > 1 ? "s " : " ") p[n] ")" }' | sort)
  if [ -n "$listening" ]; then
    check "These programs accept connections from the network:"$'\n'"$(bullets <<<"$listening")" \
          "Make sure each one is needed. Uninstall or stop anything that is not."
  else
    ok
  fi
fi

# -------------------------------------------------------------------- Docker
if [ "$DOCKER" -eq 1 ]; then
  published=$(docker ps --format '{{.Names}}	{{.Ports}}' 2>/dev/null \
    | while IFS=$'\t' read -r cname cports; do
        grep -oE '(0\.0\.0\.0|\[::\]|::):[0-9]+(-[0-9]+)?->[0-9]+(-[0-9]+)?/(tcp|udp)' <<<"$cports" \
          | sed -E 's/^.*:([0-9-]+)->.*\/(tcp|udp)$/\1\/\2/' \
          | grep -vE '^(80|443)/tcp$|^51820/udp$' \
          | sed "s|^|$cname |"
      done | sort -u \
    | awk '{ p[$1] = p[$1] (p[$1] ? ", " : "") $2 } END { for (c in p) print c " (" p[c] ")" }' | sort)
  if [ -n "$published" ]; then
    check "These containers can be reached by the whole network, and Docker skips the firewall for them:"$'\n'"$(bullets <<<"$published")" \
          "Put them behind the reverse proxy, or publish them as 127.0.0.1:PORT:PORT in their compose file."
  else
    ok
  fi

  if container_match 'diun|watchtower|whats-up-docker|wud|/cup'; then
    ok
  else
    fix "Nothing tells you when your Docker containers have updates." \
        "Run WUD or Diun (notify-only), so you get a message when an image has a new version."
  fi
fi

# ------------------------------------------------------------------ CrowdSec
proxy=0
if container_match 'traefik|caddy|nginx-proxy-manager|jc21|swag' \
   || ss -Htln 2>/dev/null | awk '{print $4}' | grep -Eq ':443$'; then
  proxy=1
fi

cs=()
if have cscli; then
  cs=(cscli)
else
  csname=$(awk 'tolower($2) ~ /^(docker\.io\/)?crowdsecurity\/crowdsec(:|$)/ { print $1; exit }' <<<"$CONTAINERS")
  [ -n "$csname" ] && cs=(docker exec "$csname" cscli)
fi

if [ "${#cs[@]}" -gt 0 ]; then
  if "${cs[@]}" bouncers list -o json 2>/dev/null | grep -q '"name"'; then
    ok
  else
    fix "CrowdSec is running, but nothing blocks the attackers it spots (no bouncer)." \
        "Add a CrowdSec bouncer to the reverse proxy."
  fi
elif [ "$proxy" -eq 1 ]; then
  fix "There is a web server or reverse proxy here, but no CrowdSec to block attackers." \
      "Install CrowdSec with a bouncer on the reverse proxy."
else
  check "No CrowdSec found." \
        "If anything here is reachable from the internet, put it behind a reverse proxy with CrowdSec."
fi

# ---------------------------------------------------------------- Monitoring
if container_match 'uptime-kuma|louislam|netdata|prometheus|grafana|gatus|beszel|glances|zabbix|checkmk' \
   || service_active netdata || service_active prometheus-node-exporter || service_active zabbix-agent; then
  ok
else
  fix "No monitoring found, so nobody hears about problems." \
      "Set up Uptime Kuma with phone notifications (for example via ntfy)."
fi

# ----------------------------------------------------------------------- VPN
if [ -n "$(ip -o link show type wireguard 2>/dev/null)" ] \
   || ip link show tailscale0 >/dev/null 2>&1 \
   || container_match 'wg-easy|wireguard|tailscale|headscale|netbird|zerotier' \
   || service_active tailscaled; then
  ok
else
  check "No VPN found." \
        "Set up WireGuard (wg-easy) or Tailscale, so you can reach things from outside without opening ports."
fi

# ------------------------------------------------------------------ Accounts
nopass=$(awk -F: '$2 == "" { print $1 }' /etc/shadow 2>/dev/null)
if [ -n "$nopass" ]; then
  pw_cmd=$(awk '{ print "passwd " $0 }' <<<"$nopass")
  fix "These accounts have no password:"$'\n'"$(bullets <<<"$nopass")" \
      "Set a password for each one in the system's user settings." \
      "$pw_cmd" "You will be asked to type each new password twice." "tty"
else
  ok
fi

root2=$(awk -F: '$3 == 0 && $1 != "root" { print $1 }' /etc/passwd)
if [ -n "$root2" ]; then
  fix "These accounts have full root powers but are not 'root':"$'\n'"$(bullets <<<"$root2")" \
      "Find out who created them. Remove them if nobody knows."
else
  ok
fi

# --------------------------------------------------------------------- Disks
full=$(df -P -x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs 2>/dev/null \
  | awk 'NR > 1 && $5 + 0 >= 90 { print $6 " (" $5 " full)" }')
if [ -n "$full" ]; then
  check "These disks are nearly full:"$'\n'"$(bullets <<<"$full")" \
        "Free up space. A full disk stops updates and logging."
else
  ok
fi

if have smartctl; then
  failing=""
  for d in $(lsblk -dno NAME 2>/dev/null | grep -E '^(sd|nvme|hd|vd|mmcblk)'); do
    if smartctl -H "/dev/$d" 2>/dev/null | grep -q 'FAILED'; then failing+="/dev/$d"$'\n'; fi
  done
  if [ -n "$failing" ]; then
    fix "These disks report that they are failing:"$'\n'"$(bullets <<<"${failing%$'\n'}")" \
        "Back up now and replace the disk."
  else
    ok
  fi
  if service_active smartd || service_active smartmontools; then
    ok
  else
    check "Disk health is not being watched (smartd is off)." \
          "Switch on the smartmontools service." \
          "systemctl enable --now smartmontools"
  fi
else
  check "Disk health tools are not installed." \
        "$(install_hint smartmontools)" \
        "apt -y install smartmontools"
fi

# ------------------------------------------------------------------- Backups
if have timeshift || have restic || have borg || have borgmatic || have kopia \
   || have rsnapshot || have duplicity || have deja-dup \
   || container_match 'duplicati|kopia|restic|borg|backrest|urbackup'; then
  ok
else
  check "No backup tool found on this machine." \
        "If anything here matters, back it up to the NAS and off-site too (3-2-1)."
fi

# ---------------------------------------------------------- Router UPnP
if have upnpc; then
  upnp=$(timeout 15 upnpc -l 2>&1)
  if grep -q 'Found valid IGD' <<<"$upnp"; then
    maps=$(grep -cE '^[[:space:]]*[0-9]+[[:space:]]+(TCP|UDP)' <<<"$upnp")
    fix "The router has UPnP switched on, so devices can open holes to the internet by themselves ($maps open now)." \
        "Turn off UPnP in the router settings, then check its port forwards."
  else
    ok
  fi
else
  MISSING_TOOLS+=(miniupnpc)
fi

# ------------------------------------------------------- Network-side checks
smb1_check() {   # $1 address, $2 "The NAS" / "The router at x", $3 fix hint
  tcp_open "$1" 445 || return
  if ! have nmap; then MISSING_TOOLS+=(nmap); return; fi
  if nmap -Pn -p445 --script smb-protocols "$1" 2>/dev/null | grep -Eq 'NT LM 0\.12|SMBv1'; then
    fix "$2 accepts SMB1, an old and insecure file-sharing protocol." "$3"
  else
    ok
  fi
}

check_device() {   # $1 address, $2 label (router/device)
  local addr="$1" what="The $2 at $1" res
  if ! reachable "$addr"; then
    check "Could not reach the $2 at $addr." "Check the address and run the script again."
    return
  fi
  if tcp_open "$addr" 23; then
    fix "$what has Telnet switched on (it sends passwords unencrypted)." \
        "Switch Telnet off in its settings."
  else
    ok
  fi
  if tcp_open "$addr" 21; then
    check "$what has FTP switched on (unencrypted)." \
          "Switch it off unless you use it."
  else
    ok
  fi
  if have curl && tcp_open "$addr" 80; then
    res=$(curl -s -o /dev/null -m 5 -w '%{http_code} %{redirect_url}' "http://$addr/")
    if [[ "$res" =~ ^2 ]]; then
      check "$what shows a web page over plain HTTP (unencrypted)." \
            "If it is the admin page, use https:// instead, and turn off plain HTTP if the settings allow it."
    else
      ok
    fi
  fi
  smb1_check "$addr" "$what" "Switch off SMB1 (also called CIFS or NT1) in its settings."
}

for d in ${DEVICES[@]+"${DEVICES[@]}"}; do
  check_device "${d%%|*}" "${d#*|}"
done

# ----------------------------------------------------------------- NAS probe
NAS_DONE=0
if [ -n "$NAS" ]; then
  if ! tcp_open "$NAS" 5000 && ! tcp_open "$NAS" 5001 && ! tcp_open "$NAS" 445; then
    check "Could not reach the NAS at $NAS." \
          "Check the address. Find it in the router's device list or with Synology Assistant."
  else
    NAS_DONE=1

    if tcp_open "$NAS" 23; then
      fix "The NAS has Telnet switched on (it sends passwords unencrypted)." \
          "DSM: Control Panel > Terminal & SNMP > untick Telnet."
    else
      ok
    fi
    if tcp_open "$NAS" 22; then
      check "The NAS has SSH switched on." \
            "Switch it off unless you use it: Control Panel > Terminal & SNMP."
    else
      ok
    fi
    if tcp_open "$NAS" 21; then
      check "The NAS has FTP switched on." \
            "Switch it off unless you use it: Control Panel > File Services > FTP."
    else
      ok
    fi

    if have curl; then
      if tcp_open "$NAS" 5000; then
        res=$(curl -s -o /dev/null -m 5 -w '%{http_code} %{redirect_url}' "http://$NAS:5000/")
        if [[ "$res" =~ ^3[0-9][0-9]\ https:// ]]; then
          ok
        else
          fix "The NAS login page works over plain HTTP (unencrypted)." \
              "DSM 7: Control Panel > Login Portal > tick 'redirect HTTP connections to HTTPS'. DSM 6: Network > DSM Settings."
        fi
      fi
      if tcp_open "$NAS" 5001; then
        ver=$(curl -sk -o /dev/null -m 5 --http2 -w '%{http_version}' "https://$NAS:5001/")
        if [ "$ver" = "2" ]; then
          fix "The NAS has HTTP/2 switched on." \
              "DSM: Control Panel > Security > Advanced > untick 'Enable HTTP/2'."
        else
          ok
        fi
        if curl -sk -o /dev/null -m 5 -D - -H 'Accept-Encoding: gzip, deflate, br' "https://$NAS:5001/" \
           | grep -qi '^content-encoding:'; then
          fix "The NAS has HTTP compression switched on." \
              "DSM: Control Panel > Security > Advanced > untick 'Enable HTTP Compression'."
        else
          ok
        fi
      fi
    fi

    smb1_check "$NAS" "The NAS" \
      "DSM: Control Panel > File Services > SMB > Advanced > minimum SMB protocol: SMB2."
  fi
fi

# -------------------------------------------------------------------- Report
# Number findings within their section, in the order they were found.
I_NUM=()
nf=0; nc=0
for i in "${!I_LEVEL[@]}"; do
  if [ "${I_LEVEL[$i]}" = "fix" ]; then nf=$((nf + 1)); I_NUM[i]=$nf; else nc=$((nc + 1)); I_NUM[i]=$nc; fi
done

# How a command is shown to copy and paste: with sudo, and wrapped in
# sh -c when it uses redirection or chaining.
show_cmd() {
  case "$1" in
    *'>'*|*'|'*|*'&'*|*';'*) printf "sudo sh -c '%s'" "$1" ;;
    *) printf 'sudo %s' "$1" ;;
  esac
}

print_item() {   # $1 index
  local i="$1" line
  printf ' %2d. %s\n' "${I_NUM[$i]}" "${I_TEXT[$i]%%$'\n'*}"
  if [[ "${I_TEXT[$i]}" == *$'\n'* ]]; then
    while IFS= read -r line; do printf '       %s\n' "$line"; done <<<"${I_TEXT[$i]#*$'\n'}"
  fi
  printf '     -> %s\n' "${I_HINT[$i]}"
  if [ -n "${I_CMD[$i]}" ]; then
    if [[ " ${I_FLAGS[$i]} " == *" norun "* ]]; then
      printf '     In a terminal:\n'
    else
      printf '     Or in a terminal:\n'
    fi
    if [[ "${I_CMD[$i]}" == *$'\n'* ]]; then
      printf '     (paste one line at a time and wait for each to finish)\n'
    fi
    while IFS= read -r line; do printf '       %s%s%s\n' "$C_CMD" "$(show_cmd "$line")" "$C_RST"; done <<<"${I_CMD[$i]}"
  fi
}

C_CMD=""; C_RST=""
report() {
  local r="$1" y="$2" g="$3" b="$4" n="$5" i d
  C_CMD="${6:-}"; C_RST="$n"
  echo
  echo "${b}Security audit: $(hostname), $(date '+%Y-%m-%d %H:%M')${n}"
  echo "System: $OS_PRETTY (kernel $(uname -r))"
  [ -n "$NAS" ] && echo "NAS checked: $NAS"
  for d in ${DEVICES[@]+"${DEVICES[@]}"}; do echo "Also checked: ${d#*|} ${d%%|*}"; done
  echo

  if [ "$nf" -gt 0 ]; then
    echo "${r}${b}MUST FIX ($nf)${n}"
    for i in "${!I_LEVEL[@]}"; do [ "${I_LEVEL[$i]}" = "fix" ] && print_item "$i"; done
    echo
  fi
  if [ "$nc" -gt 0 ]; then
    echo "${y}${b}WORTH A LOOK ($nc)${n}"
    for i in "${!I_LEVEL[@]}"; do [ "${I_LEVEL[$i]}" = "check" ] && print_item "$i"; done
    echo
  fi

  echo "${g}Passed: $PASSED checks.${n}"
  echo
  echo "${b}CHECK BY HAND (the script cannot see these)${n}"
  echo " - Router: no port forwards except the VPN, remote admin off, firmware up to date."
  if [ "$NAS_DONE" -eq 1 ]; then
    echo " - NAS: DSM up to date, QuickConnect off, OAuth Service removed, Auto Block on,"
  else
    echo " - NAS: run this again and give the NAS address when asked. Also:"
    echo "   DSM up to date, QuickConnect off, OAuth Service removed, Auto Block on,"
  fi
  echo "   'admin' and 'guest' accounts disabled, snapshots and an off-site backup."
  echo " - 2FA on every service, internal ones too: DSM, router, every admin page."
  if [ "${#MISSING_TOOLS[@]}" -gt 0 ]; then
    echo
    echo "For a few extra checks: ${C_CMD}$(show_cmd "apt -y install $(printf '%s\n' "${MISSING_TOOLS[@]}" | sort -u | paste -sd' ' -)")${C_RST}"
  fi
}

BLUE=""
if [ -t 1 ]; then
  BLUE=$'\e[94m'
  report $'\e[31m' $'\e[33m' $'\e[32m' $'\e[1m' $'\e[0m' "$BLUE"
else
  report "" "" "" "" ""
fi

home_dir="/root"
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
  home_dir=$(getent passwd "$SUDO_USER" | cut -d: -f6)
fi
out="$home_dir/security-audit-$(date +%Y-%m-%d).txt"
if report "" "" "" "" "" >"$out" 2>/dev/null; then
  [ -n "${SUDO_USER:-}" ] && chown "$SUDO_USER": "$out" 2>/dev/null
  echo
  echo "A copy of this report is saved in: $out"
fi

# ----------------------------------------------------------------- Fix now
# Offer to run the commands, one finding at a time, only when someone is
# at the keyboard. The restart always comes last.
runnable=()
for pass in first last; do
  for i in "${!I_LEVEL[@]}"; do
    [ -n "${I_CMD[$i]}" ] || continue
    [[ " ${I_FLAGS[$i]} " == *" norun "* ]] && continue
    is_last=0; [[ " ${I_FLAGS[$i]} " == *" last "* ]] && is_last=1
    if { [ "$pass" = "first" ] && [ "$is_last" -eq 0 ]; } || { [ "$pass" = "last" ] && [ "$is_last" -eq 1 ]; }; then
      runnable+=("$i")
    fi
  done
done
if [ "${#MISSING_TOOLS[@]}" -gt 0 ]; then
  add extra "Install tools for a few extra checks (router UPnP, SMB1)." "" \
      "apt -y install $(printf '%s\n' "${MISSING_TOOLS[@]}" | sort -u | paste -sd' ' -)"
  last_i=$(( ${#I_LEVEL[@]} - 1 )); I_NUM[last_i]=""
  # Before the restart, if there is one.
  if [ "${#runnable[@]}" -gt 0 ] && [[ " ${I_FLAGS[${runnable[-1]}]} " == *" last "* ]]; then
    runnable=( "${runnable[@]:0:${#runnable[@]}-1}" "$last_i" "${runnable[-1]}" )
  else
    runnable+=("$last_i")
  fi
fi

if [ "${#runnable[@]}" -gt 0 ] && [ -t 0 ] && [ -t 1 ]; then
  B=$'\e[1m'; N=$'\e[0m'
  echo
  echo "${B}FIX NOW${N}"
  echo "${#runnable[@]} of these can be fixed from here. You will see each command first."
  echo "Type y and Enter to run it, or just press Enter to skip it."
  [ "$OVER_SSH" -eq 1 ] && echo "You are connected over SSH, so some fixes need you to type 'yes' in full."

  # Quiet, safe package installs: no questions, keep existing config files,
  # and skip needrestart (its default restarts services, Docker included).
  aptconf=$(mktemp)
  printf 'Dpkg::Options { "--force-confdef"; "--force-confold"; };\n' >"$aptconf"
  export APT_CONFIG="$aptconf" DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 NEEDRESTART_MODE=l

  done_n=0; skip_n=0; fail_n=0; ran_log=""
  for i in "${runnable[@]}"; do
    case "${I_LEVEL[$i]}" in
      fix)   label="MUST FIX ${I_NUM[$i]}" ;;
      check) label="WORTH A LOOK ${I_NUM[$i]}" ;;
      *)     label="EXTRA" ;;
    esac
    echo
    echo "${B}[$label] ${I_TEXT[$i]%%$'\n'*}${N}"
    [ -n "${I_WARN[$i]}" ] && echo "  Note: ${I_WARN[$i]}"
    echo "  Will run:"
    while IFS= read -r line; do echo "    ${BLUE}$(show_cmd "$line")${N}"; done <<<"${I_CMD[$i]}"
    if [ "$OVER_SSH" -eq 1 ] && [ -n "${I_WARN[$i]}" ]; then
      read -r -p "  Type yes to run it, or press Enter to skip: " reply </dev/tty
      [ "$reply" = "yes" ] || reply=""
    else
      read -r -p "  Run it now? [y/N] " reply </dev/tty
    fi
    case "$reply" in
      y|Y|yes|Yes|YES) ;;
      *) echo "  Skipped."; skip_n=$((skip_n + 1)); continue ;;
    esac
    ok_run=1
    # Only commands that need typing (passwd) get the keyboard.
    input=/dev/null
    [[ " ${I_FLAGS[$i]} " == *" tty "* ]] && input=/dev/tty
    while IFS= read -r line; do
      echo "  > ${BLUE}$(show_cmd "$line")${N}"
      if ! bash -c "$line" <"$input"; then ok_run=0; break; fi
    done <<<"${I_CMD[$i]}"
    if [ "$ok_run" -eq 1 ]; then
      echo "  Done."; done_n=$((done_n + 1)); ran_log+=" - done: ${I_TEXT[$i]%%$'\n'*}"$'\n'
    else
      echo "  That did not work (see the messages above). The rest of this fix was skipped."
      fail_n=$((fail_n + 1)); ran_log+=" - FAILED: ${I_TEXT[$i]%%$'\n'*}"$'\n'
    fi
  done
  rm -f "$aptconf"

  echo
  echo "Fixed: $done_n. Skipped: $skip_n. Did not work: $fail_n."
  if [ -n "$ran_log" ] && [ -w "$out" ]; then
    { echo; echo "FIXES RUN ($(date '+%H:%M'))"; printf '%s' "$ran_log"; } >>"$out"
  fi
  if [ "$done_n" -gt 0 ]; then
    read -r -p "Check again now to confirm? [Y/n] " reply </dev/tty
    case "$reply" in
      n|N|no|No|NO) ;;
      *) exec env AUDIT_RERUN=1 AUDIT_NAS="$NAS" AUDIT_DEVICES="${DEVICES[*]+"${DEVICES[*]}"}" bash "$0" ;;
    esac
  fi
fi

[ "$nf" -eq 0 ]
