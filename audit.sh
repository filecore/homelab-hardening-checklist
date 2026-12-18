#!/usr/bin/env bash
# Homelab security audit for a Linux Mint (or Ubuntu/Debian) machine.
#
# Read-only: it looks, it never changes anything.
# Prints a short numbered list of what is missing or misconfigured, and
# saves a copy of the report to your home folder.
#
# Usage:
#   sudo bash audit.sh
#       Asks which other devices to check (NAS, router, others), then runs.
#   sudo bash audit.sh NAS_ADDRESS [OTHER_ADDRESS ...]
#       No questions: checks this machine, the NAS, and any other addresses.
#
# Optional extras for a few more checks: sudo apt install nmap miniupnpc

# Re-run under bash if started with sh.
if [ -z "${BASH_VERSION:-}" ]; then exec bash "$0" "$@"; fi
set -u

if [ "$(id -u)" -ne 0 ]; then
  echo "This needs admin rights to read some settings. Asking for your password..."
  exec sudo bash "$0" "$@"
fi

FIXES=()
CHECKS=()
PASSED=0
MISSING_TOOLS=()
NAS=""
DEVICES=()   # entries: "address|label"

fix()   { FIXES+=("$1|$2"); }
check() { CHECKS+=("$1|$2"); }
ok()    { PASSED=$((PASSED + 1)); }
have()  { command -v "$1" >/dev/null 2>&1; }
service_active() { systemctl is-active --quiet "$1" 2>/dev/null; }
pkg_installed()  { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'install ok installed'; }

# Addresses go into a bash -c string below, so only allow safe characters.
valid_addr() { [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9.:-]*$ ]]; }
tcp_open()   { timeout "${3:-3}" bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null; }
reachable()  {
  ping -c1 -W2 "$1" >/dev/null 2>&1 || tcp_open "$1" 80 2 || tcp_open "$1" 443 2 \
    || tcp_open "$1" 5000 2 || tcp_open "$1" 5001 2 || tcp_open "$1" 22 2
}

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
  echo "This checks this computer for common security gaps. It changes nothing."
  echo "It can also check your NAS and other devices over the network."
  echo "A few quick questions first. Press Enter to accept a suggestion."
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

if [ "$#" -gt 0 ]; then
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

echo "Checking, this takes a few seconds..."

# ---------------------------------------------------------------- OS support
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  codename="${UBUNTU_CODENAME:-${DEBIAN_CODENAME:-${VERSION_CODENAME:-}}}"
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
  if [ -z "$eol" ]; then
    check "Could not tell whether ${PRETTY_NAME:-this OS} still gets security fixes." \
          "Check the release is still supported at linuxmint.com."
  elif [[ ! "$eol" > "$now" ]]; then
    fix "${PRETTY_NAME:-This OS} no longer gets security fixes (support ended $eol)." \
        "Upgrade to a current Linux Mint release. Back up first."
  elif [[ ! "$eol" > "$soon" ]]; then
    check "${PRETTY_NAME:-This OS} stops getting security fixes in $eol." \
          "Plan the upgrade to the next Linux Mint release."
  else
    ok
  fi
fi

# ------------------------------------------------------------------- Updates
if have apt-get; then
  # Newest of: apt's success stamp, or any downloaded package index.
  last=$(stat -c %Y /var/lib/apt/periodic/update-success-stamp /var/lib/apt/lists/*Release 2>/dev/null \
    | sort -n | tail -1)
  last="${last:-0}"
  age_days=$(( ($(date +%s) - last) / 86400 ))
  if [ "$last" -eq 0 ]; then
    fix "This computer has never checked for updates." \
        "Open Update Manager and click Refresh, then turn on automatic updates (item below)."
  elif [ "$age_days" -gt 7 ]; then
    fix "The list of available updates was last refreshed $age_days days ago." \
        "Open Update Manager and click Refresh, then turn on automatic updates (item below)."
  else
    ok
  fi

  sim=$(LC_ALL=C apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null)
  total=$(grep -c '^Inst ' <<<"$sim")
  sec=$(grep '^Inst ' <<<"$sim" | grep -ci 'security')
  if [ "$sec" -gt 0 ]; then
    fix "$sec security updates are waiting to be installed ($total updates in total)." \
        "Install them in Update Manager, or run: sudo apt update && sudo apt upgrade"
  elif [ "$total" -gt 0 ]; then
    check "$total updates are waiting to be installed." \
          "Install them in Update Manager when convenient."
  else
    ok
  fi
fi

if [ -f /var/run/reboot-required ]; then
  fix "The computer needs a restart to finish installing updates." \
      "Restart it."
else
  ok
fi

auto=0
if systemctl is-enabled --quiet mintupdate-automation-upgrade.timer 2>/dev/null \
   || [ -e /var/lib/linuxmint/mintupdate-automatic-upgrades.enabled ]; then
  auto=1
fi
if pkg_installed unattended-upgrades \
   && apt-config dump 2>/dev/null | grep -q 'APT::Periodic::Unattended-Upgrade "1"'; then
  auto=1
fi
if [ "$auto" -eq 1 ]; then
  ok
else
  fix "Updates are not installed automatically." \
      "Update Manager > Edit > Preferences > Automation > turn on automatic updates."
fi

# ------------------------------------------------------------------ Firewall
if ! have ufw; then
  fix "No firewall (ufw) is installed." \
      "Run: sudo apt install ufw gufw, then switch it on in Firewall Configuration."
elif [ "$UFW_ACTIVE" -eq 0 ]; then
  fix "The firewall is switched off." \
      "Switch it on in Firewall Configuration (gufw). If you connect over SSH, allow SSH first."
elif ufw status verbose 2>/dev/null | grep -Eq '(deny|reject) \(incoming\)'; then
  ok
else
  fix "The firewall is on but lets everything in by default." \
      "Run: sudo ufw default deny incoming"
fi

# ----------------------------------------------------------------------- SSH
if have sshd && { service_active ssh || service_active sshd; }; then
  cfg=$(sshd -T 2>/dev/null)
  if [ -z "$cfg" ]; then
    check "Could not read the SSH server settings." \
          "Run 'sudo sshd -t' to see why."
  else
    val() { awk -v k="$1" '$1 == k { print $2; exit }' <<<"$cfg"; }

    if [ "$(val passwordauthentication)" = "yes" ]; then
      fix "SSH accepts passwords (it should accept keys only)." \
          "Once key login works, set 'PasswordAuthentication no' in /etc/ssh/sshd_config."
    else
      ok
    fi

    kbd=$(val kbdinteractiveauthentication)
    [ -z "$kbd" ] && kbd=$(val challengeresponseauthentication)
    if [ "$kbd" = "yes" ] && [ "$(val usepam)" = "yes" ]; then
      fix "SSH accepts passwords through its 'keyboard-interactive' login." \
          "Set 'KbdInteractiveAuthentication no' in /etc/ssh/sshd_config."
    else
      ok
    fi

    if [ "$(val permitrootlogin)" = "yes" ]; then
      fix "SSH allows logging in directly as root." \
          "Set 'PermitRootLogin no' in /etc/ssh/sshd_config."
    else
      ok
    fi

    port=$(val port)
    if [ "$UFW_ACTIVE" -eq 1 ]; then
      if ufw status 2>/dev/null | grep -Eq "^(${port}(/tcp)?|OpenSSH)[[:space:]]+ALLOW([[:space:]]+IN)?[[:space:]]+Anywhere"; then
        check "SSH (port $port) can be reached by every device on the network." \
              "Allow it only from the VPN: sudo ufw allow from <VPN subnet> to any port $port, then remove the 'Anywhere' rule."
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
      print name "(" port ")"
    }' | sort -u | paste -sd, - | sed 's/,/, /g')
  if [ -n "$listening" ]; then
    check "These programs accept connections from the network: $listening" \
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
    | awk '{ p[$1] = p[$1] (p[$1] ? " " : "") $2 } END { for (c in p) print c " (" p[c] ")" }' \
    | sort | paste -sd, - | sed 's/,/, /g')
  if [ -n "$published" ]; then
    check "These containers can be reached by the whole network, and Docker skips the firewall for them: $published" \
          "Put them behind the reverse proxy, or publish them as 127.0.0.1:PORT:PORT."
  else
    ok
  fi

  if container_match 'diun|watchtower|whats-up-docker|wud|/cup'; then
    ok
  else
    fix "Nothing tells you when your Docker containers have updates." \
        "Run Diun (notify-only) so you get a message when an image has a new version."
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
nopass=$(awk -F: '$2 == "" { print $1 }' /etc/shadow 2>/dev/null | paste -sd, - | sed 's/,/, /g')
if [ -n "$nopass" ]; then
  fix "These accounts have no password: $nopass" \
      "Set one with 'sudo passwd NAME', or lock the account with 'sudo passwd -l NAME'."
else
  ok
fi

root2=$(awk -F: '$3 == 0 && $1 != "root" { print $1 }' /etc/passwd | paste -sd, - | sed 's/,/, /g')
if [ -n "$root2" ]; then
  fix "These accounts have full root powers but are not 'root': $root2" \
      "Find out who created them. Remove them if nobody knows."
else
  ok
fi

# --------------------------------------------------------------------- Disks
full=$(df -P -x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs 2>/dev/null \
  | awk 'NR > 1 && $5 + 0 >= 90 { print $6 " (" $5 ")" }' | paste -sd, - | sed 's/,/, /g')
if [ -n "$full" ]; then
  check "Nearly full: $full" \
        "Free up space. A full disk stops updates and logging."
else
  ok
fi

if have smartctl; then
  failing=""
  for d in $(lsblk -dno NAME 2>/dev/null | grep -E '^(sd|nvme|hd|vd|mmcblk)'); do
    if smartctl -H "/dev/$d" 2>/dev/null | grep -q 'FAILED'; then failing="$failing /dev/$d"; fi
  done
  if [ -n "$failing" ]; then
    fix "These disks report that they are failing:$failing" \
        "Back up now and replace the disk."
  else
    ok
  fi
  if service_active smartd || service_active smartmontools; then
    ok
  else
    check "Disk health is not being watched (smartd is off)." \
          "Run: sudo systemctl enable --now smartmontools"
  fi
else
  check "Disk health tools are not installed." \
        "Run: sudo apt install smartmontools"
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
report() {
  local r="$1" y="$2" g="$3" b="$4" n="$5" i item text hint d
  echo
  echo "${b}Security audit: $(hostname), $(date '+%Y-%m-%d %H:%M')${n}"
  [ -n "$NAS" ] && echo "NAS checked: $NAS"
  for d in ${DEVICES[@]+"${DEVICES[@]}"}; do echo "Also checked: ${d#*|} ${d%%|*}"; done
  echo

  if [ "${#FIXES[@]}" -gt 0 ]; then
    echo "${r}${b}MUST FIX (${#FIXES[@]})${n}"
    i=1
    for item in "${FIXES[@]}"; do
      text="${item%%|*}"; hint="${item#*|}"
      printf ' %2d. %s\n     -> %s\n' "$i" "$text" "$hint"
      i=$((i + 1))
    done
    echo
  fi

  if [ "${#CHECKS[@]}" -gt 0 ]; then
    echo "${y}${b}WORTH A LOOK (${#CHECKS[@]})${n}"
    i=1
    for item in "${CHECKS[@]}"; do
      text="${item%%|*}"; hint="${item#*|}"
      printf ' %2d. %s\n     -> %s\n' "$i" "$text" "$hint"
      i=$((i + 1))
    done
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
    echo "For a few extra checks: sudo apt install $(printf '%s\n' "${MISSING_TOOLS[@]}" | sort -u | paste -sd' ' -)"
  fi
}

if [ -t 1 ]; then
  report $'\e[31m' $'\e[33m' $'\e[32m' $'\e[1m' $'\e[0m'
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

[ "${#FIXES[@]}" -eq 0 ]
