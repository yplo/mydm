# Location, lost mode and power-off protection

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


A `location` plugin reports where devices are, sends a last location when a device shuts down or its battery is nearly empty, and puts lost devices into a locked lost mode. Power-off can be restricted so a thief can't simply switch a device off.

**Where the location comes from (works offline):**

|  | Satellite (GPS) | Network location |
| --- | --- | --- |
| Android | GPS through the platform location service; the device owner keeps location switched on | Known Wi-Fi networks and cell towers |
| Windows | Built-in GPS where present (Windows location service) | Known Wi-Fi networks and subnets |
| Linux | GPS through ModemManager or gpsd where present | Known Wi-Fi networks and subnets |

**Network location without internet:** online positioning services aren't reachable offline, so admins map their own Wi-Fi access points (BSSIDs), SSIDs and subnets to sites, buildings and floors. Devices then report "Warehouse B, floor 2" even without GPS.

**When locations are sent:**

- On a schedule when location tracking is on (default every 15 minutes), and after significant movement or a network change
- **At shutdown and power-off:** the agent sends its last known location and state the moment shutdown starts (Windows pre-shutdown notice, a systemd unit ordered before shutdown on Linux, the shutdown broadcast on Android). It sends the cached position at once rather than waiting for a new GPS fix, because shutdown leaves only seconds.
- **Last gasp:** when the battery drops below a set level (default 5%)
- **In lost mode:** every 2 minutes
- Offline devices queue locations and send them when they reconnect.

**Lost mode:**

|  | Android (fully managed and company-owned) | Windows | Linux |
| --- | --- | --- | --- |
| Lock | Full-screen lost-mode screen in lock task: message and phone number, nothing else usable | Locks immediately; only admins can sign in; message shown before sign-in | Locks sessions; user logins disabled; message on the login screen |
| Location | Frequent updates; on Android 13+ also through Android's own lost-mode location API | Frequent updates | Frequent updates |
| Extra protection | Sound at full volume on request; airplane mode and safe boot blocked | Optionally forces BitLocker recovery at next boot, so the disk can't be read without the recovery key | Optionally removes the TPM unlock from LUKS, so the next boot needs the recovery passphrase |
| Wipe | Optional automatic wipe after a set time in lost mode | Optional | Optional |

Lost mode is turned off by an admin, or offline with the challenge-response code (a new `EXIT_LOST` action).

**Locking power-off:**

|  | What can be locked | What can't |
| --- | --- | --- |
| Android | In kiosk and lost mode the power menu is hidden, so power-off and restart aren't offered; safe mode is blocked | Outside kiosk and lost mode Android offers no way to hide the power menu; holding the power button for a forced restart can't be blocked |
| Windows | Shut down and restart removed from Start, the sign-in screen and Ctrl+Alt+Del; shutdown right limited to admins; power button set to do nothing | Holding the power button cuts power in hardware |
| Linux | Power-off and reboot denied to non-admins by policy rules; power key ignored; desktop power options hidden (GNOME and KDE) | Holding the power button cuts power in hardware |

Because a hardware power cut can't be prevented, the shutdown and last-gasp reports exist so the last location is known anyway.

**Privacy and control:**

- Location tracking is off by default and turned on per group; lost mode and power-off locking are separate settings.
- BYOD work profiles never report location. Company-owned work profiles report it only in lost mode, as Android requires.
- Users see in the agent UI when location is being collected.
- Viewing locations needs the `device.locate` permission, every view is audited, and lost mode can require a second admin's approval. Check local privacy and employment law before turning tracking on.
- Location history is kept 30 days by default, within the storage budget.

**Console:** a map of current and past locations, using map tiles from a local OpenStreetMap extract imported through the bundle (optional), or site and floor names where no map is loaded (built 22 Dec 2026: positions, accuracy circles, a device's path and the sites drawn to scale without tiles, `console/src/locationMap.tsx`; the tiles are left). Webhook events `device.location` and `device.lost_mode`. **Database:** `device_locations` (device, time, latitude, longitude, accuracy, source, site, trigger) and `location_sites` (BSSIDs, SSIDs, subnets → site, building, floor).
