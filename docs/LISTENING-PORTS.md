# Listening ports on Windows and Linux

Every program that waits for connections from other machines is a way into a device. MyDM shows these ports on Windows and Linux devices, records which of them are really used, and then closes all others. A port stays open only when a policy makes an exception for it.

<!-- toc:begin -->
**Contents**

- [How it works](#how-it-works)
- [See the ports](#see-the-ports)
- [Check the exceptions](#check-the-exceptions)
- [Close the ports](#close-the-ports)
- [Settings](#settings)
- [What devices do](#what-devices-do)
- [What is recorded](#what-is-recorded)
<!-- toc:end -->

## How it works

1. **Training.** Devices list their open ports and record which ones are used, by which program and from which networks. Nothing is closed. This starts by itself with the agent's update.
2. **Exceptions.** After about two weeks, MyDM proposes one exception for each port in use. You check them and publish them as a policy.
3. **Closing.** You turn closing on, one device group at a time. From then on, those devices turn away every incoming connection without an exception.

Outgoing connections are never touched. A device therefore always reaches MyDM, and you can undo a mistake from the console.

## See the ports

**Security → Listening ports** lists the ports of all devices with the program or service behind them.

![The Listening ports page](images/console-ports.png)

- **New** means that a port appeared after the device's first report. Look at the program and choose **Mark as known** when it belongs there. Marking a port neither opens nor closes it.
- **Remote access** and **Sensitive service** point out ports such as SSH, Remote Desktop, file sharing and databases.
- **Runs from a user's folder** means that the program lies where an ordinary user can change it.
- **Changing port** is a port the system hands out anew each time, so its number says nothing.

The tab **Listening ports** on a device's page shows the same for one device. Ports that only the device itself can reach are counted, not listed.

![The ports of one device](images/console-device-ports.png)

## Check the exceptions

Click **Check exceptions** beside a group. Each line is a port that other machines used in the last 30 days, with the networks they came from.

![Proposed exceptions for a group](images/console-ports-exceptions.png)

1. Tick the ports that should stay open. Ports used from the internet, and programs in a user's folder, aren't ticked at first: look at them twice.
2. **Only from this network** limits an exception to the networks shown. It is ticked at first for remote access such as SSH and Remote Desktop.
3. Click **Create a policy with … exceptions**.

You can also write exceptions by hand: add **Incoming port exceptions** (`desktop.port_exceptions@1`) to a policy. The exceptions of all policies on a device add up. An exception can name a protocol, ports, a program, a Windows service or systemd unit, networks, and a time when it ends. Inbound allow rules of a **Firewall** setting count as exceptions too.

> **Windows services:** name the ports too. Windows can't tell some services from others that run in the same program, for example in `svchost.exe`. An exception for such a service without ports isn't used, and the device's **Listening ports** tab says so.

> **Ping:** closed devices don't answer ping. If your monitoring pings them, add an exception with the protocol **Ping**.

## Close the ports

Click **Close ports…** in the same place. The page warns when a port in use has no exception yet, or when the group has trained for less than 14 days. Something used once a month, such as a backup, may be missing then.

![Closing the ports of a group](images/console-ports-close.png)

Start with a small group. Connections that are turned away are recorded, so a missing exception shows up in the same list as **blocked**.

**To undo it,** click **Open the ports again**. The devices open their ports at their next check-in and keep recording.

## Settings

Under **Settings → Listening ports**, and for one group on the group's settings:

| Setting | What it does |
| --- | --- |
| **Incoming ports** (`ports.hardening`) | **Train** (from the start), **Closed**, or **Off**: devices list their ports and record no use. Turn on **Closed** per group, not for everyone |
| **Train for** (`ports.training_days`) | After how many days a group counts as ready (14). MyDM never closes ports by itself |

Records are deleted after 90 days. You can change that with **Keep use of incoming ports for** (`history.port_use_days`) in the Settings.

## What devices do

- **Linux** needs nftables (`nft`). MyDM keeps a table of its own beside firewalld, ufw and Docker, and changes none of their rules. A port has to be allowed in both. Ports that Docker or Podman publish are closed like others. Kubernetes' own ports are recorded, not closed.
  After a restart, ports are closed once the agent runs, some seconds after the network.
- **Windows 10, 11 and Server 2016 or later** use the Windows firewall. While training, MyDM turns on the firewall's log. When ports are closed, allow rules made on the PC no longer count, only MyDM's exceptions and those of your domain's group policies. Block rules made on the PC stay in force.
  MyDM reports ports as closed only once Windows says that the rules are in effect.
- **Another firewall:** when a security product has replaced the Windows firewall, or it is switched off, MyDM can't close ports there. The device says so on its page.
- **Windows 7 and 8, FreeBSD and Android** don't report ports. Android doesn't let apps see them.

## What is recorded

For each day, port and program: how many connections, how many were turned away, and the networks they came from (`192.0.2.0/24`, never a single address). MyDM doesn't record who connected or what was sent.
