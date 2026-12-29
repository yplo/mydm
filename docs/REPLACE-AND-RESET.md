# Replacing and resetting devices

How to swap a device for new hardware, and how to clear one so someone else can use it or it can leave the company.

<!-- toc:begin -->
**Contents**

- [Which one do I need?](#which-one-do-i-need)
- [Replace a device](#replace-a-device)
  - [Approval by a second admin](#approval-by-a-second-admin)
  - [From the command line](#from-the-command-line)
  - [The states of a replacement](#the-states-of-a-replacement)
- [Reset a phone](#reset-a-phone)
- [Erase a computer from MyDM](#erase-a-computer-from-mydm)
- [Before you reset a computer](#before-you-reset-a-computer)
- [Reset a Windows PC](#reset-a-windows-pc)
- [Reinstall from the network](#reinstall-from-the-network)
- [When something goes wrong](#when-something-goes-wrong)
<!-- toc:end -->

## Which one do I need?

| You want to | Do this |
| --- | --- |
| Give someone a new PC or phone with the same setup | [Replace the device](#replace-a-device) |
| Clear a phone | [Wipe it from the console](#reset-a-phone) |
| Clear a Windows or Linux PC from MyDM | [Wipe it from the console](#erase-a-computer-from-mydm) |
| Clear a PC that MyDM can't erase | [Reset this PC](#reset-a-windows-pc) on a Windows PC, or [reinstall it from the network](#reinstall-from-the-network) |
| Stop managing a device and leave its files alone | **Unenroll** on its page ([what it undoes](WINDOWS-LINUX.md#managing)) |

**Retiring a computer doesn't erase it:** it loses its access to MyDM, but its accounts, files, apps and settings stay until you reset it.

## Replace a device

The new device gets the old one's group, user and management mode, so the same policies and apps arrive by themselves. Passwords, certificates and unlock codes are never copied, and neither are the person's files: move those with your own backup or sync tool.

You need the role Admin or Owner.

1. Open the old device under **Devices** and choose **Replace device**.

   ![The old device's page with Replace device](images/console-replace-01-device-page.png)

2. Choose how the new device is recognized:
   - **A one-time enrollment command** (computers) or **A QR code for the new phone**. It works once.
   - **Its serial number**: the next device that enrolls with this serial number takes over, whichever token it uses. Good for a delivery of new PCs. A PC whose maker left a placeholder there (`Default string`) enrolls with its mainboard's serial number, which isn't on the box: use the command or QR code for it. Personal phones don't report a serial number, so use the QR code for them.
3. Choose what happens to the old device:

   | Choice | What happens | Phones | Computers that can be erased |
   | --- | --- | --- | --- |
   | **Wipe the old device once the new one has enrolled** | Erased a few minutes after the new one enrolls | Yes, the usual choice | Yes |
   | **Wipe the old device now** | Erased before the new one is there | Yes | Yes |
   | **Keep both for a few days, then wipe the old one** | Both work for 1 to 90 days, then the old one is erased | Yes | Yes |
   | **Retire the old record without a wipe** | Loses its access when the new one enrolls; nothing is erased | Yes, the only choice for a personal phone | Yes, chosen unless you change it |

   ![The choices for a Windows laptop](images/console-replace-02-options.png)

4. Choose **Start replacement**. A phone gets a QR code: scan it on the new phone's welcome screen ([how](ANDROID-ENROLLMENT.md)). A computer gets a command: choose **Copy** and run it on the new computer, in PowerShell **as administrator** on Windows or in a terminal on Linux and FreeBSD. Treat it like a password until it is used.

   ![The command for the new laptop](images/console-replace-03-command.png)

5. The new device appears in the device list within a minute, with the old one's user and group. Its **Timeline** names the device it replaced.

   ![The new laptop's timeline](images/console-replace-04-timeline.png)

6. **If you retired an old computer, clear it now**, before you hand it on: [Windows](#reset-a-windows-pc), [Linux](#reinstall-from-the-network).

A computer that MyDM can't erase offers only the last choice and says why. To erase one, type its name to confirm; for Linux also choose the boot profile it is reinstalled with.

The command or QR code waits 72 hours unless you chose otherwise. To stop a replacement that is still waiting, open the old device, choose **Replace device** and then **Cancel the waiting replacement**.

### Approval by a second admin

An Owner can require that a second admin agrees: **Settings → Approvals → Approval before a device is replaced**. Then:

1. **Start replacement** only asks. There is no token or QR code yet, and nothing is wiped.
2. A different admin sees **Replacements to approve** on the home page, opens the old device, chooses **Replace device**, and then **Approve** or **Deny**. If the old device will be wiped, they need the right to wipe devices too.
3. Once approved, either of them chooses **Replace device** and **Start replacement** on the same page, and the QR code or command appears.

A request that nobody answers, or an approved one that nobody starts, ends after the hours chosen in the form (72 unless changed).

### From the command line

```sh
mydmctl devices replace <id> --retire-old retire      # a computer, left as it is
mydmctl devices replace <id> --retire-old wipe_on_contact --boot-profile <id>   # a Linux computer, erased
mydmctl devices replace <id>                          # a phone: wiped once the new one has enrolled
mydmctl devices replace <id> --serial <new serial>    # recognize the new device by its serial number
mydmctl devices replacements                          # every replacement and its state
mydmctl devices replace-cancel <replacement id>
mydmctl devices replace-approve <replacement id>      # or replace-deny: as the second admin
mydmctl devices replace-start <replacement id>        # once approved: prints the token
```

### The states of a replacement

`mdm-api/src/replace.rs` and the enrollment's `link_replacement` move the status:

```mermaid
stateDiagram-v2
    [*] --> pending: Replace device
    [*] --> waiting_approval: Replace device, approval required
    waiting_approval --> approved: second admin approves
    waiting_approval --> denied: second admin denies
    waiting_approval --> cancelled: admin cancels
    waiting_approval --> expired: time runs out
    approved --> pending: Start replacement
    approved --> cancelled: admin cancels
    approved --> expired: time runs out
    pending --> enrolled: new device enrolls
    pending --> cancelled: admin cancels
    pending --> expired: time runs out
    enrolled --> done: old device retired
    pending --> done: enrolls with retire
    done --> [*]
    denied --> [*]
    cancelled --> [*]
    expired --> [*]
```

## Reset a phone

**Wipe** on the phone's page erases a company phone and returns it to its factory settings. On a **personal phone** it removes only the work profile: the person's own apps, photos and files stay. The command waits until the phone is online, and it can't be undone.

## Erase a computer from MyDM

| | Windows 10 and 11 | Linux that starts with GRUB |
| --- | --- | --- |
| What happens | Windows resets itself and removes everything | The PC restarts into the installer of a boot profile, which erases the disk and installs a fresh system |
| Afterwards | Windows' first-start screens, no longer enrolled | A new device in the boot profile's group, ready as a spare |
| It needs | Windows' recovery environment turned on; not Windows Home or Server | [Network boot](NETBOOT.md) set up with a boot profile, a wired network, and enough memory for the installer (Ubuntu: 8 GB, since it holds its whole ISO in memory). The PC's own boot menu isn't needed |

You need the role Admin or Owner. A laptop must be on its charger.

1. Read [Before you reset a computer](#before-you-reset-a-computer).
2. Open the device and choose **Wipe**. If MyDM can't erase this computer, it says why.
3. For Linux, choose the boot profile.
4. Type the device's name and choose **Erase this computer**.

   ![Erase this computer on a Linux PC's page, with the boot profile to reinstall it with](images/console-erase.png)

The computer gets the command at its next sync. It checks itself first; if something is missing, nothing is erased and the reason is on its page under **Commands**. When all is well, its record is retired and the erase starts. After you fix what was missing, the console offers **Wipe** again once the computer has sent its next inventory, within 6 hours.

**Erase not finished** on a retired computer's page means it called in again after its erase began. It tries again by itself for a day. If the message stays, reset the PC by hand.

**Leave the PC switched on until it has overwritten its drives.** Deleting files isn't enough: they can be recovered. So MyDM also overwrites all internal drives once, about 15 minutes per 100 GB on a hard disk and less on an SSD. USB drives are left alone; erase those yourself.

On Windows, MyDM starts Windows' own **Reset this PC** with **Remove everything** and **Clean the drive**. **Keep the PC on power and don't switch it off during the reset.** Windows tries again after a power cut, but Microsoft warns that on some PCs an interrupted reset can leave the PC unable to start, and then Windows must be reinstalled ([reinstall it from the network](#reinstall-from-the-network) or from installation media). After the reset, the overwrite runs in the fresh Windows as a second pass, through its file system. In tests on 23 Dec 2026 before the drive was cleaned by the reset, at first about 5% of the old files' data on C: could still be read from the raw disk, and after a fix 11 KB; with the drive cleaned by the reset (24 Dec 2026) 1 KB, in the unused end of a file Windows installed (none on other partitions and drives). This is not a certified data erasure: where that matters, use a certified erasure tool or destroy the drive. The PC writes what it managed to `C:\Windows\Logs\mydm-erase.log`.

![A Windows PC after the erase: Windows' first-start screens](images/windows-11-after-reset.png)

- **Linux** does this first, before it installs the new system. In a test on 27 Dec 2026, nothing of the 200 MB planted in a person's home, in `/srv`, on a second drive and in a file deleted before could be read back afterwards, nor any of 500 small files.
- **Windows** does it after the reset, while the first-start screens are already showing. To see whether it is done, open `C:\Windows\Logs\mydm-erase.log` after you set the PC up: it says `the erase is complete`. One small file, Windows' page file, is cleared when the PC next shuts down or restarts. Switched off too early, it starts over the next time the PC is on.

This isn't a certified data erasure. If your rules ask for one, destroy the drive or use the maker's secure erase.

```sh
mydmctl devices erase-info <id>                       # can it be erased, and how the last erase went
mydmctl devices wipe <id>                             # a phone or a Windows PC
mydmctl devices wipe <id> --boot-profile <profile id> # a Linux PC
```

## Before you reset a computer

1. **Save the files someone still needs.** A reset removes every account and its files.
2. **Get the BitLocker recovery key** if the drive is encrypted: on the device's page, under **BitLocker recovery keys**, choose **Show recovery key**. Windows may ask for it during the reset.
3. **Decide whether the PC stays in MyDM:**
   - **It stays** (for the next person): reset it, then enroll it again. MyDM recognizes the hardware and retires the old record, so it isn't listed twice. The device's user is kept too: change it on the new record.
   - **It leaves** (sold, returned): choose **Unenroll** on its page first and wait until it says **Retired**, then reset it. If the PC no longer starts or connects, [replace it](#replace-a-device) or leave the record: it can't do anything without the PC.

## Reset a Windows PC

For Windows 10 and 11, at the PC, with an administrator account. On a laptop, plug in the power.

1. Open **Settings → System → Recovery** (Windows 10: **Settings → Update & Security → Recovery**).
2. Next to **Reset this PC**, choose **Reset PC** (Windows 10: **Get started**).
3. Choose **Remove everything**. The other choice, **Keep my files**, leaves the accounts on the PC.
4. Choose **Local reinstall**. Use **Cloud download** if Windows is damaged; it needs an internet connection.
5. If the PC is leaving the company, choose **Change settings** and turn on **Clean data**. It takes much longer and makes deleted files harder to recover. Microsoft says the reset doesn't meet government or industry standards for erasing data, so use a certified erasure tool where you need one.
6. Choose **Reset**. The PC restarts several times and ends at Windows' first-start screens.

No administrator can sign in? Hold **Shift** while choosing **Restart** on the sign-in screen, then **Troubleshoot → Reset this PC**. This is where Windows usually asks for the BitLocker recovery key.

Microsoft's own page: [Reset your PC](https://support.microsoft.com/en-us/windows/reset-your-pc-0ef73740-b927-549b-b7c9-e6f2b48d275e).

**To use the PC again with MyDM,** finish the first-start screens and run the one-line command from **Devices → Enrollment**.

## Reinstall from the network

This erases the disk and installs a fresh Windows or Linux that enrolls by itself. It is the way to reset a Linux PC. Network boot must be set up once, with a boot profile for that system: see [Installing and recovering PCs from the network](NETBOOT.md).

1. On the device's page, open **Reinstall from the network**, pick the boot profile, choose how it starts from the network, and confirm. A UEFI computer can restart and [start from the network by itself](NETBOOT.md#starting-from-the-network-by-itself).

   ![A reinstall armed on the device page](images/console-netboot-reinstall-armed.png)

2. If you chose to start it by hand, start the PC from the network within 24 hours, for example from its boot menu (often F12). The PC shows a 10-second warning, where any key cancels, then erases the disk and installs.
3. The PC comes back **with the same name, group, policies and apps**. For another person, change its user and group on the new record.

Without network boot, install Linux again from a USB stick and enroll it with the one-line command.

## When something goes wrong

| What you see | What to do |
| --- | --- |
| A computer's replacement stays at **enrolled** | The old PC hasn't been online since, or its erase was refused; its page says why under **Commands**. The new PC works. Unenroll the old one and the replacement closes |
| **not erased: this computer's agent can't erase it** | Update the agent, or reset the PC by hand |
| The new device enrolled but didn't take over | It used another token, or the serial number was typed differently. Cancel the waiting replacement, start it again and run the new command on the device |
| **a replacement for this device is already waiting** | Cancel it first, as above |
| Windows says it can't find the recovery environment | Run `reagentc /enable` as administrator and try again, or reinstall the PC from the network |
| A reset PC is listed twice | Its maker left the serial number empty or a placeholder, and its agent was too old to report the mainboard's serial number instead, so MyDM couldn't recognize it. Unenroll can't reach the old record any more; it does no harm |
