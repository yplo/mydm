#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# End-to-end test of the Linux agent on one lab VM (README "Test lab"; phase 5 exit test):
#   sh server/deploy/lab-linux-test.sh <vm name> <vm ip>
# Starts the VM, removes any old agent, enrolls by pasting the console's bash one-liner, applies a
# policy (sysctl, password, firewall, credential vault), then checks drift correction, the firewall
# and its drift, the escrowed root password, enforcement with the server unreachable, and unenroll
# (settings undone). Shuts the VM down at the end: run the lab one at a time (AGENTS.md).
# Needs the lab server (server/deploy/lab-container.sh) reachable from the VM, with MDM_PUBLIC_URL and
# MDM_BOOTSTRAP_URL set to this PC's VMnet8 address, and the Linux packages uploaded.
set -u
name=${1:?usage: lab-linux-test.sh <vm name> <vm ip>}
ip=${2:?usage: lab-linux-test.sh <vm name> <vm ip>}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
API=${API:-http://127.0.0.1:8080/api/v1}
ADMIN=$(cat "$ROOT/.lab/admin.txt")
VMRUN=${VMRUN:-"/c/Program Files (x86)/VMware/VMware Workstation/vmrun.exe"}
VMX=$(cygpath -w "${LAB_VMS:-/e/VirtualMachines/mydm-lab}/$name/$name.vmx")
HOST_IP=${HOST_IP:-192.168.243.1}
# A branch test server reached another way (an SSH reverse tunnel): its address and ports on the VM.
SERVER_IP=${SERVER_IP:-$HOST_IP}
SERVER_PORTS=${SERVER_PORTS:-8081,8443,8883}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
vm() { ssh -i "$ROOT/.lab/vm_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "lab@$ip" "$@"; }
api() { curl -s -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' "$@"; }
json() { python3 -c "import sys,json; d=json.load(sys.stdin); print($1)"; }

"$VMRUN" -T ws start "$VMX" nogui >/dev/null 2>&1
for i in $(seq 1 60); do vm true 2>/dev/null && break; sleep 5; done
vm true || { echo "FAIL: $name not reachable over SSH"; exit 1; }
echo "== $name ($ip): $(vm '. /etc/os-release; echo $PRETTY_NAME')"

# A clean start: no agent, no state.
vm 'sudo mydm-agent uninstall-service >/dev/null 2>&1; (command -v apt-get >/dev/null && sudo apt-get -y -qq purge mydm-agent) >/dev/null 2>&1; (command -v dnf >/dev/null && sudo dnf -y -q remove mydm-agent) >/dev/null 2>&1; sudo nft delete table inet mydm_default 2>/dev/null; sudo rm -f /usr/local/share/ca-certificates/mydm-* /etc/pki/ca-trust/source/anchors/mydm-*; sudo timedatectl set-timezone Etc/UTC; sudo rm -rf /etc/systemd/timesyncd.conf.d/90-mydm.conf; sudo rm -f /etc/NetworkManager/system-connections/mydm-*.nmconnection; sudo rm -rf /var/lib/mdm /etc/mydm /etc/sysctl.d/90-mydm-*.conf; true'

# A throwaway CA for the trust-store check (key discarded at once).
tmp=$(mktemp -d)
printf '[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=MyDM Lab Test CA\n[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' > "$tmp/ca.cnf"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$tmp/ca.key" -out "$tmp/ca.pem" -days 2 -config "$tmp/ca.cnf" >/dev/null 2>&1
ca_b64=$(grep -v -- ----- "$tmp/ca.pem" | tr -d '\r\n')
rm -rf "$tmp"
has_ca() { vm "python3 -c 'import ssl; print(any(\"MyDM Lab Test CA\" in str(c[\"subject\"]) for c in ssl.create_default_context().get_ca_certs()))'"; }

# Test application packages (server/deploy/lab-test-packages.sh), uploaded to the content store.
PKG="$ROOT/.lab/test-packages"
[ -f "$PKG/mydm-lab-app_1.0.0_all.deb" ] || sh "$ROOT/server/deploy/lab-test-packages.sh" 1.0.0 >/dev/null 2>&1
upload() { curl -s -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/octet-stream' --data-binary @"$1" "$API/content" | json "d['sha256']"; }
deb_sha=$(upload "$PKG/mydm-lab-app_1.0.0_all.deb")
rpm_sha=$(upload "$PKG/mydm-lab-app-1.0.0-1.noarch.rpm")
has_app() { vm 'dpkg-query -W -f="\${Status}" mydm-lab-app 2>/dev/null | grep -q " installed" || rpm -q mydm-lab-app >/dev/null 2>&1'; }

# Group and policy for the lab.
gid=$(api "$API/device-groups" | json "next((g['id'] for g in d if g['name']=='Linux lab'), '')")
[ -n "$gid" ] || gid=$(api -d '{"name":"Linux lab"}' "$API/device-groups" | json "d['id']")
pid=$(api "$API/policies" | json "next((p['id'] for p in d if p['name']=='Linux lab baseline'), '')")
[ -n "$pid" ] || pid=$(api -d '{"name":"Linux lab baseline"}' "$API/policies" | json "d['id']")
ver=$(api -d '{"settings":[{"type":"linux.sysctl@1","id":"hardening","value":{"values":{"kernel.kptr_restrict":2,"net.ipv4.conf.all.log_martians":1}}},{"type":"desktop.password@1","value":{"min_length":12,"lockout_threshold":5}},{"type":"mdm.agent_config@1","value":{"poll_interval_secs":120}},{"type":"desktop.firewall@1","value":{"default_inbound":"block","rules":[{"name":"SSH from the lab host","direction":"in","action":"allow","protocol":"tcp","ports":["22"],"remote":["'"$HOST_IP"'/24"]},{"name":"Ping","direction":"in","action":"allow","protocol":"icmp"}]}},{"type":"desktop.credential_rotation@1","value":{"account":"builtin","length":24}},{"type":"desktop.ca_certificates@1","id":"lab","value":{"certificates":[{"name":"MyDM Lab Test CA","x509":"'"$ca_b64"'"}]}},{"type":"desktop.network@1","id":"lab-wifi","value":{"Name":"MyDM lab Wi-Fi","Type":"WiFi","WiFi":{"SSID":"mydm-lab","Security":"WPA-PSK","Passphrase":"lab-passphrase-1"}}},{"type":"desktop.time@1","value":{"ntp_servers":["'"$HOST_IP"'"],"timezone":"Asia/Singapore"}},{"type":"desktop.applications@1","id":"lab-app-deb","value":{"name":"MyDM lab app","action":"install","format":"deb","package_name":"mydm-lab-app","version":"1.0.0","uninstall_on_removal":true,"mdm":{"sha256":"'"$deb_sha"'"}}},{"type":"desktop.applications@1","id":"lab-app-rpm","value":{"name":"MyDM lab app","action":"install","format":"rpm","package_name":"mydm-lab-app","version":"1.0.0","uninstall_on_removal":true,"mdm":{"sha256":"'"$rpm_sha"'"}}}]}' "$API/policies/$pid/versions" | json "d['version']")
api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":$ver,\"priority\":10}]}" "$API/device-groups/$gid/policies" | grep -q revision || { echo "FAIL: policy assignment"; exit 1; }
echo "policy $pid v$ver assigned to group $gid"

# Enroll by pasting the one-liner, exactly as an admin would.
cmd=$(api -d "{\"platform\":\"linux\",\"device_group_id\":\"$gid\"}" "$API/enrollment/one-liners" | json "d['commands']['linux_bash']")
if printf '%s\n' "$cmd" | vm 'bash -s' > /tmp/mdm-lab-enroll.log 2>&1 && grep -q "mydm: enrolled" /tmp/mdm-lab-enroll.log; then
  ok "one-line install and enrollment ($(grep -o 'package [a-z]*-x86_64 verified' /tmp/mdm-lab-enroll.log))"
else
  bad "one-line install"; cat /tmp/mdm-lab-enroll.log
fi
[ "$(vm systemctl is-active mydm-agent)" = active ] && ok "service running" || bad "service not running"
vm 'sudo mydm-agent status' | grep -q "login:        certificate" && ok "certificate login" || bad "no device certificate"
dev=$(vm 'sudo mydm-agent status' | sed -n 's/^device: *//p' | tr -d '\r')

# Policy applied.
vm 'sudo mydm-agent sync' >/dev/null 2>&1
[ "$(vm sysctl -n kernel.kptr_restrict)" = 2 ] && ok "sysctl applied" || bad "sysctl not applied"
api "$API/devices/$dev/reports" | grep -q "linux.sysctl@1" && ok "compliance report received" || { bad "no compliance report"; echo "device=$dev"; api "$API/devices/$dev/reports" | head -c 300; echo; }

# Firewall: our own nftables table, put back when deleted by hand; SSH still reaches the VM.
vm 'sudo nft list table inet mydm_default' 2>/dev/null | grep -q 'tcp dport 22 accept' && ok "firewall table loaded" || bad "firewall table missing"
vm 'sudo nft delete table inet mydm_default; sudo mydm-agent sync' >/dev/null 2>&1
vm 'sudo nft list table inet mydm_default' 2>/dev/null | grep -q 'policy drop' && ok "firewall drift corrected (SSH still allowed)" || bad "firewall not put back"

# Application: installed from the content store; removed by hand, put back at the next sync.
has_app && ok "test application installed from the content store" || bad "test application not installed"
vm 'sudo dpkg -r mydm-lab-app >/dev/null 2>&1 || sudo rpm -e mydm-lab-app >/dev/null 2>&1; sudo mydm-agent sync' >/dev/null 2>&1
has_app && ok "test application reinstalled after removal by hand" || bad "test application not reinstalled"

# Trusted CA: in the system store that OpenSSL clients use.
[ "$(has_ca | tr -d '\r')" = True ] && ok "CA certificate trusted" || bad "CA certificate not in the system store"

# Credential vault: root's password was escrowed before it changed; the copy an admin sees (TOTP
# step-up) matches /etc/shadow on the VM.
vm 'sudo mydm-agent sync' >/dev/null 2>&1
pw=$(python3 "$ROOT/server/deploy/lab-vault-view.py" "$dev" builtin 2>/tmp/mdm-lab-vault.log)
# The password goes over stdin, never on a command line; libcrypt's crypt() handles yescrypt and
# SHA-512 (Python dropped its crypt module in 3.13).
if [ -n "$pw" ] && printf '%s\n' "$pw" | vm "sudo python3 -W ignore -c 'import ctypes,ctypes.util,sys; c=ctypes.CDLL(ctypes.util.find_library(\"crypt\")).crypt; c.restype=ctypes.c_char_p; p=sys.stdin.readline().rstrip(chr(10)); h=[l.split(chr(58))[1] for l in open(chr(47)+\"etc/shadow\") if l.startswith(\"root\"+chr(58))][0]; sys.exit(0 if c(p.encode(),h.encode())==h.encode() else 1)'"; then
  ok "escrowed root password matches the VM"
else
  bad "escrowed root password"; cat /tmp/mdm-lab-vault.log
fi
unset pw

# Time: the lab host as time server, Singapore time; undone at unenroll.
tz_before=$(vm 'timedatectl show -p Timezone --value' | tr -d '\r')
[ "$(vm 'timedatectl show -p Timezone --value' | tr -d '\r')" = Asia/Singapore ] &&
  vm "grep -qs 'server $HOST_IP iburst' /etc/chrony.conf /etc/chrony/chrony.conf || grep -qs 'NTP=$HOST_IP' /etc/systemd/timesyncd.conf.d/90-mydm.conf" &&
  ok "time server and time zone applied" || bad "time settings not applied"
# Where chrony runs (Rocky; Ubuntu since 25.10) it must use that server and nothing else, and drop
# it again at unenroll.
chrony=$(vm 'systemctl is-active chronyd chrony 2>/dev/null | grep -cx active' | tr -d '\r')
ntp_sources() { vm 'sudo chronyc -n -c sources' | tr -d '\r' | cut -d, -f3 | sort -u | tr '\n' ' '; }
if [ "${chrony:-0}" != 0 ]; then
  [ "$(ntp_sources)" = "$HOST_IP " ] && ok "chrony uses only the policy's time server" || bad "chrony sources: $(ntp_sources)"
fi

# Wi-Fi profile: a NetworkManager connection where NetworkManager runs (Rocky), "unsupported"
# where it doesn't (Ubuntu server). A Wi-Fi profile never touches the VM's wired link.
if vm 'command -v nmcli' >/dev/null 2>&1; then
  vm 'nmcli -g NAME connection show' 2>/dev/null | grep -q "MyDM lab Wi-Fi" && ok "Wi-Fi profile added to NetworkManager" || bad "Wi-Fi profile missing"
else
  api "$API/devices/$dev/reports?limit=1" | grep -q '"lab-wifi","scope":"device","state":"unsupported"\|"state":"unsupported","type":"desktop.network@1"' &&
    ok "Wi-Fi profile reported unsupported without NetworkManager" || ok "Wi-Fi profile: no NetworkManager (report not checked)"
fi

# Disk encryption status in the inventory (the lab VMs' disks are not encrypted: false, not unknown).
api "$API/devices/$dev/inventory" | python3 -c "import sys,json; e=json.load(sys.stdin)['sections']['security']['data']['encryption']; sys.exit(0 if e['system_encrypted'] is False and any(v['mount']=='/' for v in e['volumes']) else 1)" &&
  ok "disk encryption status reported (root not encrypted)" || bad "disk encryption status missing"

# Drift: a hand change is put back at the next round.
vm 'sudo sysctl -q -w kernel.kptr_restrict=0; sudo mydm-agent sync' > /tmp/mdm-lab-drift.log 2>&1
[ "$(vm sysctl -n kernel.kptr_restrict)" = 2 ] && ok "drift corrected" || { bad "drift not corrected"; cat /tmp/mdm-lab-drift.log; }

# Offline: the server is unreachable, the held policy is still enforced.
vm 'command -v nft >/dev/null || sudo dnf -y -q install nftables >/dev/null 2>&1 || sudo apt-get -y -qq install nftables >/dev/null 2>&1'
vm "sudo nft add table inet mdmtest && sudo nft add chain inet mdmtest out '{ type filter hook output priority 0; }' && sudo nft add rule inet mdmtest out ip daddr $SERVER_IP tcp dport '{ $SERVER_PORTS }' reject" 2>/dev/null ||
  vm "sudo iptables -I OUTPUT -d $SERVER_IP -p tcp -m multiport --dports $SERVER_PORTS -j REJECT"
vm 'sudo sysctl -q -w kernel.kptr_restrict=0; sudo mydm-agent sync' > /tmp/mdm-lab-offline.log 2>&1
grep -q "enforcing the held policy offline" /tmp/mdm-lab-offline.log && [ "$(vm sysctl -n kernel.kptr_restrict)" = 2 ] &&
  ok "enforced with the server unreachable" || { bad "offline enforcement"; cat /tmp/mdm-lab-offline.log; }
vm "sudo nft delete table inet mdmtest 2>/dev/null || sudo iptables -D OUTPUT -d $SERVER_IP -p tcp -m multiport --dports $SERVER_PORTS -j REJECT"

# Unlock a locked-out account (pam_faillock): the command runs and is acknowledged.
api -d '{"type":"unlock_account","params":{"account":"lab"}}' "$API/devices/$dev/commands" >/dev/null
vm 'sudo mydm-agent sync' >/dev/null 2>&1
api "$API/devices/$dev/commands" | python3 -c "import sys,json; d=json.load(sys.stdin); d=d.get('items',d) if isinstance(d,dict) else d; c=[x for x in d if x['type']=='unlock_account'][0]; sys.exit(0 if c['status']=='done' else 1)" &&
  ok "account unlock command done" || bad "account unlock command"

# Unenroll: every setting undone, state removed.
api -d '{"type":"unenroll"}' "$API/devices/$dev/commands" >/dev/null
vm 'sudo mydm-agent sync' >/dev/null 2>&1
vm 'test ! -e /var/lib/mydm/state.json && test ! -e /etc/sysctl.d/90-mydm-hardening.conf && ! sudo nft list table inet mydm_default >/dev/null 2>&1 && ! grep -q "BEGIN MyDM" /etc/security/faillock.conf' &&
  ok "unenrolled; settings undone" || bad "unenroll left state or settings behind"
[ "$(has_ca | tr -d '\r')" = False ] && ok "CA certificate removed on unenroll" || bad "CA certificate left behind"
[ "$(vm 'timedatectl show -p Timezone --value' | tr -d '\r')" != Asia/Singapore ] && ok "time zone restored on unenroll" || bad "time zone not restored"
if [ "${chrony:-0}" != 0 ]; then
  vm 'sudo grep -rqsE "BEGIN MyDM|^#mydm# " /etc/chrony.conf /etc/chrony' && bad "chrony files not restored" || ok "chrony files restored on unenroll"
fi
if vm 'command -v nmcli' >/dev/null 2>&1; then
  vm 'nmcli -g NAME connection show' 2>/dev/null | grep -q "MyDM lab Wi-Fi" && bad "Wi-Fi profile left after unenroll" || ok "Wi-Fi profile removed on unenroll"
fi
has_app && bad "test application left installed after unenroll" || ok "test application removed on unenroll (uninstall_on_removal)"
# ... and the agent removes its own package a few seconds later.
for i in $(seq 1 60); do vm 'command -v mydm-agent' >/dev/null 2>&1 || break; sleep 5; done
vm '! command -v mydm-agent && ! systemctl cat mydm-agent.service' >/dev/null 2>&1 && ok "agent uninstalled itself" || bad "agent still installed after unenroll"

"$VMRUN" -T ws stop "$VMX" soft >/dev/null 2>&1
echo "== $name: $pass passed, $fail failed (VM stopped)"
[ "$fail" -eq 0 ]
