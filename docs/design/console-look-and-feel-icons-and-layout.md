# Console look and feel: icons and layout

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


The console should be quick to scan: icons where they carry meaning, plain language everywhere, and
no dependency on anything outside the MDM (offline sites get the same console).

**Icons:**

- **Navigation and actions:** one bundled SVG icon set (an open-source line-icon set such as Lucide,
  shipped inside the console build, never loaded from a CDN), used for the side navigation (devices,
  groups, policies, enrollment, apps, keys, access, audit), command buttons (lock, sync, restart,
  message, wipe, unenroll) and status (compliant, failed, pending, offline, retired).
- **Platforms:** Android, Windows and Linux badges on devices, settings, policies and app rows,
  with a distribution mark for Linux devices (Ubuntu, Rocky, Debian…) from the inventory.
- **App icons:** taken from the package when it is uploaded or first reported, stored in the content
  store by SHA-256 and served from `/api/v1/app-icons/{sha256}`: Android from the APK's launcher icon
  (adaptive icons rendered to PNG), Windows from the MSI's or EXE's icon resource, Linux from the
  package's desktop file icon or a generic package icon. The agents report an icon hash with each
  app in the inventory and upload the icon once on request, so the server never fetches icons from
  the internet. Apps without one get a coloured letter tile.
- **Device models:** a small device-type icon (phone, tablet, laptop, desktop, server, VM) from the
  inventory's form factor and hypervisor detection.

**Layout:**

- Dashboard home: device counts by platform and compliance, devices not seen for a while,
  certificates and keys expiring, pending approvals, recent failed commands. Built 16 Dec 2026
  (`feature/fleet-dashboard`): `#/dashboard` is the home page (`console/src/dashboard.tsx`), from one
  read-only call `GET /api/v1/dashboard` (`mdm-api/src/dashboard.rs`, `device.view`, the caller's
  device groups only) with the device counts and the compliance profile rates; devices not seen for
  the setting `devices.not_seen_days`. Certificates and keys, approvals and failed commands are not
  on it yet.
- Lists with filters as chips, saved views, column chooser, CSV export, and bulk actions with a
  confirmation that names the count.
- Device page in tabs (overview, settings and compliance, apps, inventory, commands, history) with
  the identity block (serial, asset tag, IMEIs, model) at the top.
- Dark mode following the browser setting, with QR codes always on white (AGENTS.md rule).
- Keyboard shortcuts for search and navigation; accessible colours and labels (WCAG 2.1 AA).
