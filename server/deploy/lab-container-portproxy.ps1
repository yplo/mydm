# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab, run once as administrator: lets lab VMs on VMnet8 reach the mdm container
# (lab-container.sh), which WSL publishes on 127.0.0.1 only. Forwards 192.168.243.1:8081, :8443
# and :8883 to 127.0.0.1 and allows them from the VMnet8 subnet only. -Remove undoes both.
param([switch]$Remove, [string]$HostIp = '192.168.243.1', [string]$Subnet = '192.168.243.0/24')
$ErrorActionPreference = 'Stop'
$ports = 8081, 8443, 8883
$rule = 'MyDM lab container (VMnet8)'
foreach ($p in $ports) {
  netsh interface portproxy delete v4tov4 listenaddress=$HostIp listenport=$p 2>$null | Out-Null
  if (-not $Remove) {
    netsh interface portproxy add v4tov4 listenaddress=$HostIp listenport=$p connectaddress=127.0.0.1 connectport=$p | Out-Null
  }
}
Get-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue | Remove-NetFirewallRule
if (-not $Remove) {
  # The proxy runs in the IP Helper service (svchost), so the rule is by port and subnet.
  New-NetFirewallRule -DisplayName $rule -Direction Inbound -Action Allow -Protocol TCP `
    -LocalAddress $HostIp -LocalPort $ports -RemoteAddress $Subnet | Out-Null
}
netsh interface portproxy show v4tov4
