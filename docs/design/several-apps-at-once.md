# Several apps at once

Asked for by the owner on 26 Dec 2026 ("allow to select one or more apps to add to / remove from policy", "mass set approval type between manual / automatic after quarantine / automatic / urgent deployment", "see if catalogue and updates can be merged") and approved with mock-ups the same day. The approval rules for many apps need the owner's security review before the merge. Guide: [WEB-ADMIN.md](../WEB-ADMIN.md#several-apps-at-once).

<!-- toc:begin -->
**Contents**

- [One page](#one-page)
- [What a tick means](#what-a-tick-means)
- [Requests](#requests)
- [Security](#security)
- [The app's page](#the-apps-page)
<!-- toc:end -->

## One page

**Apps → Catalog** and **Apps → Updates** listed the same apps. The catalog now also says which version each app has, what waits, and how new versions are approved. A strip above it narrows the page:

| View | Address | Holds |
|---|---|---|
| All apps | `#/apps` | The catalog |
| Waiting for approval | `#/apps/waiting` | Versions that wait for a person; the filters show any other version |
| Behind in a group | `#/apps/behind` | Apps that a device group still has in an older version than the newest approved one |
| Rollout paused | `#/apps/paused` | Tracked apps whose rollout stands still, and why |
| App Store requests | `#/apps/requests` | What people asked for |

`#/app-updates` and `#/apps/updates` open **Waiting for approval**. The blocklist and the rules for Windows updates moved to **Settings**, the list import to **Feeds**: each is set up once, not watched daily.

## What a tick means

Ticking an app ticks all its packages (Windows from winget, Linux from Debian, and so on). The approval rule, urgent deployment and removal act on each of them. **Add to policy** puts in one package for each platform: from the feed the policy's apps already come from, else one with an approved version. It starts with the platforms the policy has apps for, and every choice can be changed in the dialog. Packages ticked one by one all go in.

## Requests

One request for each batch, so a policy gets one new version and not one for each app.

| Request | Needs | Does |
|---|---|---|
| `POST /api/v1/apps/add-to-policy` | `policy.publish` | Adds up to 200 apps in one version. Apps without an approved version wait for one (`when_approved`) |
| `POST /api/v1/apps/remove-from-policies` | `policy.publish` | One version for each policy. `preview` says which apps, groups and devices, and whether devices uninstall |
| `POST /api/v1/apps/approval-rule` | `app.feed.manage`, all groups | `default`, `manual`, `after_quarantine` or `immediate` for up to 2000 apps |
| `POST /api/v1/apps/urgent` | `policy.publish` and `app.update.approve` | Approves the newest version of each app and moves the groups. `preview` lists them |

`move_groups` also needs `group.assign` for those groups. Every answer lists each app or policy with what became of it; one that fails has the reason and doesn't stop the others. Each app has its own audit entry.

```mermaid
flowchart TD
  pick[Tick apps] --> what{What to do}
  what -->|Add or remove| check[Check the settings of the next version]
  check -->|an app fails on its own| out[Left out, with the reason]
  check --> sign[Sign one version of each policy]
  sign --> raced{Did someone publish meanwhile?}
  raced -->|yes| again[Nothing is changed: try again]
  raced -->|no| draft[The policy's draft takes the change along]
  draft --> move{Move the groups?}
  move -->|yes| live[Live: devices follow at their next sync]
  move -->|no| later[Published, not live: assign it on the policy's page]
  what -->|Approval rule| rule[Rule of each tracked app]
  what -->|Urgent| confirm[Shows versions, groups and devices, asks why] --> approve[Approve, then move every group that isn't pinned]
```

Policies built on others ([Policy stacking](policy-stacking.md)) and those MyDM keeps itself are refused with the reason.

A removal is **published**, not a draft. The dialog says afterwards on which device groups it is live, and which keep the apps because the new version isn't assigned to them. A group held on an older version of the policy is never moved. A draft that somebody saved takes the removal along (`policy_drafts::carry`, see [Policy drafts](policy-drafts-and-install-plans.md)).

## Security

- **Automatic straight away** (`immediate`) means automatic approval with a quarantine of 0 days and no minimum watch time. Nobody sees a version before devices install it, and the quarantine, which catches most malicious releases, is gone. What still stops a version: the malware scan where it blocks, review notes (a changed install script or download host, for example), the blocklist, and needs that aren't approved. The dialog says this in red and wants a tick. The per-app **Rules** allowed the same setting before; new is doing it for many apps at once.
- **Leaving** `immediate` for another rule gives the app the server's quarantine back, so 0 days don't stay behind unseen.
- **Urgent deployment** skips the rest of the quarantine once and leaves the rule as it is. It wants a reason (kept in the audit log), shows the versions, groups and number of devices first, and deploys exactly the versions shown. It never deploys a version that needs review, and never moves a pinned group.
- **Helm charts and container images** are left out of adding, of urgent deployment and of every rule but **Manual**, with the reason. They change something that already runs, a new chart can drop values, and MyDM only watches images ([design](helm-and-container-updates.md)). So a rule other than **Manual** is chosen on the app's own page, and no batch makes a chart follow the server setting.
- Admins limited to some groups can't change approval rules, which are for everyone.

## The app's page

What an admin sets comes first: policies, details, approval rules, versions, groups. Where the app is and came from, and app control, come last. Sections open and close (`Section` with `fold` in `console/src/ui.tsx`). A closed section says what is in it, the less used ones start closed, and one that needs a person starts open. The browser remembers what a person opened or closed.
