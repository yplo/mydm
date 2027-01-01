# Process diagrams in the console

**Status:** built on branch `feature/process-diagrams` (asked for by the owner on 25 Dec 2026). Security path: `GET /api/v1/me/roles` tells every signed-in account what each role may do, which the owner reviewed and approved on 26 Dec 2026, custom roles included.

<!-- toc:begin -->
**Contents**

- [Goal](#goal)
- [What it shows](#what-it-shows)
- [How it works](#how-it-works)
- [Decisions](#decisions)
- [Adding or changing a page](#adding-or-changing-a-page)
- [Upgrading](#upgrading)
<!-- toc:end -->

## Goal

An info icon beside a page's title opens "how this works": the steps of the page's process as a flowchart, which of them the signed-in person can do, which they can't, who can, and what happens without an admin.

## What it shows

- **Green box:** the person can do the step. **Red dashed box:** they can't, and the box names the roles that can. **Grey rounded box:** the server, the device or the person using the device does it.
- Under the chart the same steps stand as a list by stage, with a sentence each, the missing permissions, every role that can do it, and a link to the page where it is done. Phones and screen readers use the list.
- The colours are never the only sign: the boxes differ in shape, border and words.
- **Every chart looks the same:** the stages are bands of one width, one under the other, with the title at the left (in the middle on a phone), and all step boxes of a chart are equally wide.
- Accounts limited to some device groups can't do steps that affect every group; those say so.

## How it works

- `console/src/processes.ts` holds the types and the logic, `processesApps.ts`, `processesDevices.ts`, `processesPeople.ts` and `processesSecurity.ts` the processes, `processView.tsx` the icon and the dialog, `processDraw.ts` the drawing.
- A step names the API calls behind it (`calls`), the permissions those need (`perms`), and permissions a handler asks for on top (`also`, `everyGroup`). **`processes.test.ts` compares `perms` with `x-mydm-permission` in `schema/openapi/api-v1.json`**, which comes from `rbac.rs` `required()`. A changed permission or a renamed route fails the test, so a diagram can't go stale unnoticed. `also` and `everyGroup` are read from the handlers by hand: check them when a handler's own check changes.
- `processFor(route)` finds a page's process, the longest matching address first. Every page of the navigation has one, except those that only show things (home, Security tools, Audit log); the test lists them.
- **What the person can do** comes from `GET /api/v1/me` (`permissions`, `device_groups`). **Who else can** comes from `GET /api/v1/me/roles`: each role's key, a custom role's name, and its permissions.
- The diagram only informs. The server checks every call as before.

## Decisions

- **Mermaid** draws the charts, as the owner asked: `@mermaid-js/mermaid-base` with only the flowchart plugin, bundled, loaded when a diagram is first opened. The full `mermaid` package would add about 7 MB of files to the console; this adds one of under 400 KB.
- Mermaid runs with `securityLevel: "strict"`, and `escapeLabel` turns its syntax and HTML in labels into character codes, because custom roles have names people typed. Ids get the prefix `n_`, because `end` alone is a Mermaid keyword.
- **`GET /me/roles` is open to every signed-in account** (`session` in `rbac.rs`). It never says who holds a role, and leaves out descriptions, history and who uses a role; those stay with `role.manage`. Without it the diagrams could only say "not you". The owner chose this on 26 Dec 2026 over naming built-in roles only, or none.

- **The colours are in `style.css`** (`.process-chart` sets Mermaid's `--mermaid-…` variables from the console's own), never in `processDraw.ts`: a colour written into the drawing stays when the theme changes, which left light text on light boxes in an open chart.
- **Mermaid fits a stage's frame to its boxes**, so `processDraw.ts` widens the frames after drawing, and `mermaidSource` links the stages invisibly (`~~~`), because Mermaid puts stages without an arrow between them side by side.

## Adding or changing a page

A new page gets a process, or joins the `routes` of one. Keep a chart to three stages and about a dozen boxes, box titles to a few words, and put the reason into the step's sentence. Then translate the texts, and look at it as Owner and as a role with few rights, in light and in dark mode.

## Upgrading

No migration, setting, secret or port. An older server has no `/me/roles`: the console says that who else may do a step could not be loaded, and shows the rest.
