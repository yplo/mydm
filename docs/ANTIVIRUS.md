# Antivirus products

PCs don't have to run Microsoft Defender. MyDM reads which antivirus protects each device, counts any of them in compliance, and works beside them. It doesn't manage the other product: settings, exclusions and licences stay in that product or its maker's console. How MyDM finds out is in [the design](design/third-party-antivirus.md).

<!-- toc:begin -->
**Contents**

- [See what protects each PC](#see-what-protects-each-pc)
- [Ask for antivirus in compliance](#ask-for-antivirus-in-compliance)
- [Suites with their own firewall](#suites-with-their-own-firewall)
- [ClamAV](#clamav)
- [When a product stops MyDM](#when-a-product-stops-mydm)
- [Remove a trial that came with the PC](#remove-a-trial-that-came-with-the-pc)
- [Tested products](#tested-products)
- [Limits](#limits)
<!-- toc:end -->

## See what protects each PC

**Security → Security tools** lists every product found, with versions and how current the definitions are. A device's page shows the same for that device.

| Shown as | What it means | Counts as protected |
| --- | --- | --- |
| On | The product protects the PC now | Yes |
| **Protection paused** | Somebody paused it for a while | No |
| **Protection expired** | The trial or subscription ended | No |
| Off | It is installed but protects nothing | No |

Windows itself turns Defender off, or to passive mode, while another antivirus is on, and back on when that one is removed. A passive Defender is not a fault.

A home product and the same maker's business product are listed under their own names. Products MyDM doesn't know by name are shown under the name they give Windows and count the same.

Windows Server has no Windows Security Center, where products register on Windows 10 and 11. There MyDM asks Defender and looks for the services of products it knows.

## Ask for antivirus in compliance

The compliance rule `antimalware-on` passes when at least one product is on and its definitions aren't known to be out of date, whichever product it is. It is in these templates:

- **Windows compliance baseline**
- **NIST SP 800-53** for Windows 11 and Windows Server
- **PCI DSS** for Windows 11 and Windows Server

A policy you made from one of them earlier keeps its rules; add this one to its profile:

```json
{ "id": "antimalware-on", "title": "Anti-malware protection is on", "severity": "high",
  "check": { "type": "antimalware" } }
```

To accept only some products, name them by their key in [the catalog](../schema/inventory/security-tools.json):

```json
"check": { "type": "antimalware", "expect": { "products": ["microsoft-defender", "eset-endpoint"] } }
```

The CIS, DISA STIG and Microsoft baseline templates ask for Defender by name, because their publishers do. On PCs with another antivirus, use the rule above and give the Defender rules an exception.

Agents older than this check report the rule as unsupported. That never counts as a failure.

## Suites with their own firewall

Some suites replace Windows' firewall. Windows then keeps its rules but doesn't filter by them. MyDM says so instead of claiming they work:

- The setting **Firewall** (`desktop.firewall@1`) shows as failed and names the product. The rules are in place and count again as soon as that product's firewall is off or the product is removed.
- [Ransomware protection](RANSOMWARE-PROTECTION.md) can't cut such a PC off from the network, and the incident says why.

Choose one firewall: turn the suite's firewall off and let MyDM manage Windows' own, or leave these PCs out of the firewall policy and set rules in the suite.

## ClamAV

On Linux, ClamAV counts as on only while its scanning service runs (`clamav-daemon` on Debian and Ubuntu, `clamd@scan` on the Red Hat family). The updater `freshclam` alone protects nothing. The service scans what other programs hand it; files are scanned as they are opened only where `clamonacc` runs too, which the inventory shows as `on_access`.

On Windows, ClamAV scans on request and doesn't register with Windows as an antivirus. Its installer sets up no service, so MyDM lists it only where its `ClamD` service was set up by hand, and even then it doesn't make a PC protected: Defender stays on beside it.

The server can scan installers with ClamAV before devices get them: **Settings → malware scan**.

## When a product stops MyDM

MyDM's agent installs software, changes settings and runs as a system service, which an antivirus may find suspicious, above all while its files are unsigned. If a product quarantines or blocks something of MyDM's:

1. Restore it in that product and add an exclusion for the folder `C:\Program Files\MyDM` and for `%ProgramData%\MyDM`.
2. Open the device's page: an agent that can't run stops reporting, so **Last seen** goes stale.
3. Report the file to the product's maker as a false alarm.

MyDM never adds exclusions or turns protection off by itself.

## Remove a trial that came with the PC

Start a policy from the template **Remove antivirus trials (Windows)**, take out the makers you want to keep, and give it to a device group. It also removes paid licences of these home products; the makers' business products are left alone. Microsoft Defender takes over once a product is gone.

| Product | How it is removed |
| --- | --- |
| Norton 360, Avast, AVG, Kaspersky, ESET, Bitdefender with its Bitdefender Agent (home products) | They refuse a silent removal. The person at the PC gets a message, opens the product's own uninstaller from the MyDM menu and confirms Windows' administrator prompt |
| McAfee (home products, WebAdvisor) | The same way; its Store app goes silently. If the uninstaller fails, MyDM can offer McAfee's removal tool |

Tried on Windows 11 on 25 December 2026, except McAfee, for which no trial was at hand. A single product can be removed from **Apps → Catalog → On devices** as well ([guide](WEB-ADMIN.md#remove-an-installed-app-through-a-policy)).

MyDM never switches off a product's protection of itself, never deletes its files and never gets around a question the maker asks. A new PC without any trial comes from a [network installation](NETBOOT.md).

## Tested products

Tried on Windows 11 25H2 in a lab VM on 21 December 2026, each product alone on a fresh copy of the VM, with trial or free editions and no account unless the table says so. For each one MyDM's agent package installed beside it, enrolled, applied a registry value, installed an app, ran a script, reported the firewall truthfully and put everything back on unenroll (`server/deploy/lab-win-antivirus-test.py`).

| Product | Version | What MyDM saw | Agent beside it |
| --- | --- | --- | --- |
| Microsoft Defender (no other product) | 4.18.26110 | on, definitions current | 8 of 8 |
| Norton 360 (trial, no account) | 26.1 | on; its own firewall replaces Windows' | 8 of 8 |
| Avast Free Antivirus | 26.11 | on; its own firewall replaces Windows' | 8 of 8 |
| AVG AntiVirus Free | 26.1 | on; its own firewall replaces Windows' | 8 of 8 |
| Kaspersky Standard | | off until a Kaspersky account signs in; Defender stays on and protects the PC meanwhile | 8 of 8 |
| Bitdefender Antivirus Free | | on, definitions not yet current right after installing; its firewall is off and Windows' stays in charge | 8 of 8 |
| ClamAV for Windows | 1.5.5 | not listed (no service; see [ClamAV](#clamav)); Defender stays on | 8 of 8 |
| ESET Internet Security | 20.0 | waits for activation (an ESET HOME account, or a trial with an email address); until then it doesn't register with Windows and Defender stays on | 8 of 8 |

With a suite such as Avast, Windows Security lists the suite as the antivirus and firewall, and Defender as off, and MyDM reads the same. A product that waits for activation, like ESET here, protects nothing yet, and MyDM counts the PC by what still runs.

Not tested:

- **McAfee**: its trial asks for a payment card, and it has no installer that runs without its web setup.
- **Kaspersky Endpoint Security**: its installer didn't finish within 20 minutes in the VM.
- **Avira** and **Trend Micro**: their web installers didn't install a product in the VM without someone at the screen.

On Linux, ClamAV was tested in containers on Ubuntu 24.04 and Rocky Linux 9 (`server/deploy/lab-linux-antivirus-test.py`, 14 of 14): nothing reported without it, not protected with only the updater, protected while the scanner runs (with the date and version of its signatures), the EICAR test file found, and not protected once stopped.

## Limits

- Releasing changed program files after a clean scan ([App control](APP-CONTROL.md)) scans with Microsoft Defender. On a PC where another product replaced Defender the device can't scan, so those files wait for your approval.
- Controlled folder access works only where Defender is the active antivirus.
