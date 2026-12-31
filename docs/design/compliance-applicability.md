# Compliance profiles only where they apply

Asked for by the owner on 31 Dec 2026: "improve compliance checks so that it only checks if applicable",
after seven Microsoft security baselines (Windows 10, 11 25H2 and 26H2, Server 2022 and 2025, Edge,
Microsoft 365 Apps) would each have tested every Windows PC of a group. Built on
`feature/compliance-applies`, contract §89.

<!-- toc:begin -->
**Contents**

- [What it does](#what-it-does)
- [Filled in by the baseline import](#filled-in-by-the-baseline-import)
- [Test only and no duplicates](#test-only-and-no-duplicates)
- [Services](#services)
- [Older agents](#older-agents)
- [Tests](#tests)
<!-- toc:end -->

## What it does

A compliance profile (`desktop.compliance_profile@1` `profile`) may say where it applies, in
`applies_to`:

- `windows`: `kind` `client` or `server`, and `min_build` / `max_build`;
- `installed`: any one of these must be present, each `{"key": "HKLM\…"}` or `{"file": "%ProgramFiles%\…"}`; an entry of another kind counts as present, so a later release can add kinds;
- `label`: what it is for, in the device's report ("Microsoft 365 Apps").

The agent checks it before testing (`mdm_core::compliance::applies::check`, agent
`compliance_profile.rs` `not_here`). A profile that doesn't apply isn't tested: the setting reports
compliant with "not applicable on this device: …", and no results are uploaded, so the device is "not
reported" for that profile on the Compliance page, never failing. Anything the agent can't read counts as
applying, so nothing is skipped by mistake.

## Filled in by the baseline import

`mdm_core::compliance::applies::for_ms_baseline` reads the release: Windows Server (2019 17763, 2022
20348, 2025 26100), Windows 10 (builds 10240 to 19045), Windows 11 (from 22000), Microsoft Edge
(`msedge.exe` present) and Microsoft 365 Apps (Office's Click-to-Run or InstallRoot key). A release it
doesn't know gets the kind of Windows only. Several Windows 11 baselines (25H2, 26H2) all apply to every
Windows 11 PC: assign the one for the release the group runs.

## Test only and no duplicates

Only enforce mode makes a device non-compliant (owner, 31 Dec 2026 and 1 Jan 2027). A failing audit-mode
profile is stored as `test_only`: the console shows **Test only**, and compliance actions and silent
sign-on, which look for `non_compliant`, leave the device alone. The server decides from the device's own
policy (`mdm-device` `audit_only.rs`), so it also holds for older agents.

Each report drops the results of profiles the device no longer has (`mdm_db::compliance::settle`). Before,
they stayed for good: a renamed setting or a removed policy left its last result on the Compliance card.
When two policies carry the same profile, the newest result counts (`ONE_PER_PROFILE`). The earlier ones are
the profile's **History**, shown when its row is opened (owner, 1 Jan 2027).

## Services

An imported baseline sets each service's start type with a `windows.service@1` setting beside the test.
Before, services were only tested, so the four Xbox rules of Windows 10 and 11 could never pass.

## Older agents

They ignore `applies_to` and test every device as before. Baselines imported before this change have no
`applies_to`: import them again, or add it to the profile.

## Tests

`mdm-core` `applies` tests (server and client, builds, apps, unknown facts never skip), the agent's
compliance profile tests.
