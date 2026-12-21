# Third-party antivirus

Windows PCs protected by another product than Microsoft Defender: naming it, knowing whether it protects, accepting it in compliance, and working beside it. The owner approved the spec on 20 Dec 2026.

<!-- toc:begin -->
**Contents**

- [Finding products](#finding-products)
- [Is it protecting?](#is-it-protecting)
- [Compliance check `antimalware`](#compliance-check-antimalware)
- [A suite with its own firewall](#a-suite-with-its-own-firewall)
- [Left out](#left-out)
<!-- toc:end -->

## Finding products

`agent/mdm-agent/src/security_tools.rs` asks Windows Security Center (`root/SecurityCenter2`), Defender itself and the services named in the catalog `schema/inventory/security-tools.json`.

- A vendor's home and business products are separate catalog entries. When several names fit what Security Center shows, the longest wins (`Catalog::by_wsc_name`).
- A product may be registered more than once. The entry that protects most decides, also about its definitions, so a leftover of an older version hides nothing.
- A product's firewall says nothing about its anti-malware: it is reported apart, as `firewall_on`.

## Is it protecting?

`productState` holds the state in bits 12 to 15 (`mdm_core::security_tools::Protection`):

| Value | `protection` | Counts as protected |
| --- | --- | --- |
| 1 | `on` | Yes |
| 2 | `snoozed` (paused for a while) | No |
| 3 | `expired` (trial or subscription ended) | No |
| 0, any other | `off` | No |

Bit `0x10` means the definitions are out of date. Microsoft documents the states, not their place in `productState`.

ClamAV protects only while its scanning service runs; the updater `freshclam` alone doesn't count. `on_access` says whether `clamonacc` runs too.

## Compliance check `antimalware`

Contract §20. It looks at every product with the category `antimalware` and passes when one meets every expectation.

| Situation | Result |
| --- | --- |
| One product on, definitions current | Pass, naming the product |
| Only paused, off or expired products, or none | Fail, with the reason per product |
| Definitions known to be out of date | Fail |
| Definitions not reported | Pass, and the result says so |
| Security Center doesn't answer (Windows Server) | Defender's own status, or a running service of a known product |
| Neither can be asked | Unsupported, never a failure |
| Windows gives no readable answer at all | Error, never a failure |
| Older agent | Unsupported |

Where Security Center answers, a product it doesn't name doesn't count, even if its service runs: ClamAV on Windows scans on request and protects nothing in the background.

The rule `antimalware-on` is in the templates `windows-compliance-baseline`, `nist-800-53r5-windows*` and `pci-dss-4-windows*`. CIS, STIG and Microsoft templates stay as published. Linux templates leave it out, since many servers run no such product on purpose; add the rule to your own profile.

## A suite with its own firewall

Windows records which product took over its firewall (`HNetCfg.FwProducts`, rule category 2). While there is one, Windows' own rules are kept but filter nothing, and its profiles may still say they are on. The agent asks before it claims anything (`agent/mdm-agent/src/plugins/firewall.rs` `PS_OTHER`):

- `desktop.firewall@1` writes its rules, so they count as soon as the other product is gone, and reports `failed`, naming the product. It never reports rules that filter nothing as working.
- Cutting a device off during a ransomware incident (`agent/mdm-agent/src/ransomware/isolate.rs`) is refused, naming the product, and no rule stays behind.

Nothing changes on a PC where Windows' firewall does the work, and an agent update doesn't write the rules again there.

## Left out

Managing a product through its vendor's console, adding exclusions or turning protection off automatically, and scanning files with another engine: releasing files after a clean scan (`agent/mdm-agent/src/app_files.rs`) needs Defender.
