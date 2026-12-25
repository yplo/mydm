# Device naming rules

<!-- toc:begin -->
**Contents**

- [Purpose](#purpose)
- [A rule](#a-rule)
  - [Placeholders](#placeholders)
  - [Ready-made templates](#ready-made-templates)
- [When a device is named](#when-a-device-is-named)
- [Host names](#host-names)
- [Who, and older agents](#who-and-older-agents)
<!-- toc:end -->

**Status: built on `feature/device-naming` (24 Dec 2026) for 26.12.24.** Security path: with `change_hostname` the server sends `set_hostname` without an admin confirming each computer (owner approved 24 Dec 2026). Contract: [§66](../contracts/v1.md). Asked for by the owner (24 Dec 2026: "Yes add user-model and other naming templates"). Builds on [device names](device-names.md): a rule renames a device the way the **Rename** button does.

## Purpose

Devices get a readable name by themselves, such as *ML-Pixel-9* or `SG-LAPTOP-7F3K2A`, without an admin renaming each one.

## A rule

The **default rule** is on from the start with the template `{initials}-{model}`, for every device whose policies have none (owner, 24 Dec 2026: "Make it optional but default to on, which can be added to policies as a template"). Admins change it or turn it off under **Devices → Device naming**. The setting `mdm.device_naming@1` in a policy overrides it for that policy's groups, merged like every setting, and can be off too. The policy templates `device-naming-*` carry the ready-made ones, and the [built-in default policy](default-agent-policies.md) of each platform has the setting from its first version (owner, 24 Dec 2026: "Also add it to default templates"); policies published before that are left alone, since the default rule covers their devices. Where a group has the setting under several ids, the highest priority counts.

| Field | Meaning |
| --- | --- |
| `enabled` | Off: devices it covers aren't named (on by default) |
| `template` | Text with placeholders, at most 200 characters |
| `change_hostname` | Windows, Linux and FreeBSD: change the computer's own host name too (off by default) |
| `restart` | Windows, with `change_hostname`: restart when the update schedule allows it (off by default) |

The server carries it out: `naming.rs` reads the setting from each group's latest signed manifest, again only when its revision changes, and keeps the result in `naming_rules`. A rule names devices enrolled since it began: the default since the server first had it, a policy's since the group's manifest was signed, either since it was last turned on.

### Placeholders

| Placeholder | Becomes | Example |
| --- | --- | --- |
| `{user}` | Device user's display name | Mei Lin |
| `{initials}` | First letter of each part of that name, in capitals | ML |
| `{org}`, `{organization}` | Organization (`branding.organization`): short form, full name | EXA, Example Pte Ltd |
| `{dept}` | Short form of the department | FIN |
| `{team}` | Short form of the device group | SAL |
| `{username}` | Device user's username, without a mail domain | mei.lin |
| `{department}` | Device user's department | Finance |
| `{model}` | Model | Pixel 9 |
| `{manufacturer}` | Maker | Google |
| `{maker}` | Short form of the maker | Dell |
| `{shortmodel}` | Short form of the model | 7440 |
| `{serial}` | Serial number | 7F3K2A91 |
| `{asset}` | Asset tag | A-1042 |
| `{platform}` | Windows, Linux, FreeBSD or Android | Android |
| `{group}` | Device group | Sales |
| `{hostname}` | Name the device reports | DESKTOP-9QK2 |
| `{n}` | Next free number under this rule | 7 |

`{serial:6}` takes the last six characters, `{user:8}` and the other texts the first eight, `{n:3}` pads to `007`.

**Initials before names** (owner, 24 Dec 2026: "Prefer initials over name for privacy reasons"): others see a computer's name on the network, so the default and the first suggestions have initials, and the ones with a full name come last and say so.

**Short forms** (owner, 24 Dec 2026: "Also provide shortform of organisation or division/team names for use"): the setting `branding.short_names` (`Human Resources = HR, Example Pte Ltd = EX`) wins; otherwise the first letters of the words, without small words and company forms (`Pte Ltd`, `GmbH`), or the first three letters of a single word. Abbreviations stay whole, and a short form made this way has at most 6 letters.

**Short makers and models** (owner, 24 Dec 2026: "Machine name should be -asus-z13 and -minisforum-um780 or equivalent"; `mdm-api/src/short_model.rs`): a short form in `branding.short_names` wins. Otherwise a maker is the name people know (`ASUSTeK COMPUTER INC.` is `ASUS`, `Micro Computer (HK) Tech Limited` is `Minisforum`), else its first word that isn't a company form. A model is its first word of three or more letters and digits with a digit in it (`Z13`, `7440`), else the text up to its first number (`Pixel 9`), else all of it without *series*. What firmware says when nobody filled it in (`To Be Filled By O.E.M.`) counts as missing. A PC that reports only `Venus series` can't be told from others of that series, so an admin gives it a short form.

**A text for what is unknown:** `{initials|lyp}` uses `lyp` when nothing is known. It follows the case of its placeholder, isn't cut by its length, and may be shortened in a host name like any text. When the value becomes known, the name follows.

**No repeated beginning:** with `:once` a value that begins with all the text before it, whatever its letter case and the signs between words, loses that beginning: `lyp-{hostname:once}` is `lyp-pc1` for `LYP-PC1`. A value that is only that text stands alone. It is asked for in the template, so names from existing templates stay as they are. Nothing repeats a counter.

**ASCII only** (owner, 24 Dec 2026: "Also avoid non ascii characters"): accents go (`Zoë` is `Zoe`), a few letters are written out (`ß` is `ss`), and the rest is left out. A user's name with nothing left gives way to the username; when that has nothing either, the part counts as missing. Non-ASCII characters in the template itself are refused.

**Upper and lower case** (owner, 24 Dec 2026: "Also allow upper or lower case fixes"): `{upper}` and `{lower}` count for everything after them, `{model:upper}` or `{user:8:lower}` for one placeholder. A host name that differs only in case is changed too, by a rule and by hand.

**Special characters** (owner, 24 Dec 2026: "Sanitise special characters"): only letters, digits, `-`, `.` and `_` stay. Apostrophes go, any other sign becomes a hyphen, in values and in the template alike.

### Ready-made templates

| Name | Template |
| --- | --- |
| Initials and model (the default) | `{initials}-{model}` |
| Initials and serial number | `{initials}-{serial:6}` |
| Organization, department and serial number | `{org}-{dept}-{serial:6}` |
| Team, initials and model | `{team}-{initials}-{model}` |
| Model and serial number | `{model}-{serial:6}` |
| Platform and serial number | `{platform}-{serial:8}` |
| Department and number | `{department}-{n:3}` |
| Group and number | `{group}-{n:3}` |
| Asset tag | `{asset}` |
| Initials and model, upper case | `{upper}{initials}-{model}` |
| Initials and model, lower case | `{lower}{initials}-{model}` |
| Initials, maker and short model, lower case | `{lower}{initials}-{maker}-{shortmodel}` |
| Model and serial number, upper case | `{upper}{model}-{serial:6}` |
| Model and serial number, lower case | `{lower}{model}-{serial:6}` |
| User and model | `{user}-{model}` |
| Username and model | `{username}-{model}` |
| User and platform | `{user}-{platform}` |

## When a device is named

```mermaid
flowchart TD
    A[Device enrolls, or its user, group or asset tag changes] --> B{Name chosen by an admin?}
    B -- yes --> C[Stays]
    B -- no --> D{Rule of its policy, else the default: on?}
    D -- no --> E[Name stays as it is]
    D -- yes --> F{Every placeholder known?}
    F -- no --> G[Reported name shows, tried again later]
    F -- yes --> H[Renamed, audited as system]
    H --> I{Host name too, first time?}
    I -- yes --> J[set_hostname is signed and queued]
    I -- no --> K[Done]
```

- **A name an admin chose always wins.** Clearing it hands the device back to the rule.
- **A missing part waits.** A phone without a device user is not named *null Pixel 9*; it is named once it has a user.
- **The name in MyDM follows** when the device's user, group or asset tag changes, with the template it was named with; a device that moves takes the rule of its new group. A number stays with its device while the rest of its name does.
- **The host name is changed only once**, when the rule first names the device, never because its user changed.
- **Turning a rule off, or taking it out of a policy,** leaves devices with the names they have.
- **Devices already enrolled** keep their names when a rule is saved or published. **Preview** lists what each would be called, and **Apply to these devices** renames them; host names change there only when that is ticked again.
- **No spaces** (owner, 24 Dec 2026: "Avoid spaces in names, use dash where feasible"): a space from a value or the template becomes a hyphen, a run of spaces and hyphens one. Names an admin types may have spaces.
- The same name twice gets `-2`, `-3` and so on.

## Host names

A host name takes only letters, digits and hyphens, so the text is made to fit: accents are dropped (é to e), spaces and other characters become hyphens. Where it is longer than 15 characters on Windows (63 elsewhere), the longest text part is shortened first and serial numbers and counters stay whole. A template that could never fit (its own text, serial numbers and counters, plus a character for each other placeholder) is refused when it is saved or published (owner, 24 Dec 2026). When nothing usable is left, such as for a name written only in Chinese characters, only the name in MyDM is set and the rule's page says so. The checks of [device names](device-names.md) stay: a domain member, a Kubernetes node or a Proxmox VE host keeps its host name.

## Who, and older agents

- Changing the default rule needs `device.command` and `group.edit`, and an account that isn't limited to device groups; applying a policy's rule needs the same rights for its group. Rules in policies need what publishing a policy needs; every change is audited, and so is every renaming.
- Agents need nothing new; an older one reports the setting `unsupported`, which counts as compliant. One without `set_hostname` is named in MyDM only.
- On personal phones a rule sees no serial number, since MyDM never has it.
