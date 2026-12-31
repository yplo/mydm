# Install all updates in the App Store

Asked for by the owner on 31 Dec 2026: "Appstore add install all manual updates button", then "Exclude optional apps". Built in the CLI session on branch `feature/store-update-all` (owner, 31 Dec 2026: "Build the install all updates in this agent session"). Contract §85 (§83 is held by `feature/signin-screen`).

<!-- toc:begin -->
**Contents**

- [What it does](#what-it-does)
- [Which updates](#which-updates)
- [Agent: agent_local@1](#agent-agent_local1)
- [Stores](#stores)
- [Older agents and clients](#older-agents-and-clients)
- [Failure cases](#failure-cases)
- [Tests](#tests)
- [Security](#security)
<!-- toc:end -->

## What it does

The App Store gets one button, **Install all updates** with the number of updates, that asks for every update the organization's policy leaves to the person. Until now each one had to be pressed on its own. The button only asks: each update is then installed in the agent's next rounds exactly as if its own **Update** had been pressed (business hours, install plans, prompts, restarts).

## Which updates

Only apps **the policy installs by itself** whose update waits for the person: `when_older: offer` (`docs/design/app-version-choices.md` "People update it"), which the agent lists today as `required: false`, `state: update_available` (`appstore::list_required`, the `waits` case). Left out (owner, 31 Dec 2026):

- **Optional apps** (`desktop.store_app@1` offers and Android's available apps): people chose them, so they keep their own **Update** button.
- **Optional drivers and firmware** (`kind: driver`, `firmware`) and Windows updates.
- Anything already `installing`, `failed` (it has **Try again**) or waiting for a restart.

The agent decides what counts, never the store: the store only pages through the list (AGENTS.md "App store"), so it can't see every app, and the same rule then holds on every client.

## Agent: agent_local@1

Additive in v1:

- **`StoreApp.policy_update`** (bool, default `false`, only in `store_list`): `true` for a policy app listed because its update waits for the person. Lets a store show which rows the button covers.
- **`store_list` answer `policy_updates`** (number, absent from older agents): how many updates the button would ask for now, counted over the whole list, not the page.
- **Request `install_updates`** (`{"v":1,"op":"install_updates"}`): the agent asks for each of them as `install_app` would, through the same checks (`appstore::askable`), and answers `{"asked": n}`. An app that stopped waiting in between is skipped, not an error. `n = 0` is a success.

Android mirrors it in `StoreActivity` and the agent's store list (`android/core`), with the same rule.

## Stores

Every store shows the button at the top of **Updates** and of **All apps**, only when `policy_updates` ≥ 1, with the number: WinUI 3 (`ui/mdm-store/StoreWindow.cpp`), the older Windows store (`ui/mdm-tray/src/store_native.rs`), the tray's web store (`ui/mdm-tray/src/store/store.js`, a new fixed-shape call on the loopback server), GNOME, KDE and Xfce (`ui/mdm-linux`), and Android (`StoreActivity`). Pressing it disables it, sends `install_updates`, and reloads the page; the rows then show **Installing**. No confirmation: each update could be asked for with one press already. The words go into `mdm_ui_core::store` (and Android's strings) in every language: "Install all updates", "Install all updates ({n})" as a plural.

## Older agents and clients

- An older agent leaves `policy_updates` out: the stores show no button. They never guess from `required: false`, which optional apps have too.
- An older client ignores the new fields; every app keeps its own **Update** button, as today.
- `install_updates` to an older agent answers the usual unknown-op error; stores send it only when `policy_updates` was there.

## Failure cases

- The agent is not reachable: the store's usual banner; nothing was asked for.
- Some updates wait for business hours, a plan or a prompt: they show as today (`pending`), never `failed`.
- The person presses again while the first ones install: those are `installing` and no longer counted.

## Tests

- Agent: `appstore` tests with a policy app (`when_older: offer`, older version installed), an optional app with an update, a driver and a firmware update: only the first is `policy_update` and counted; `install_updates` asks for exactly it; a second call asks for nothing.
- `local.rs`: the request through the socket; an unknown-op answer from an older agent in the clients' tests.
- Stores: the button's visibility from `policy_updates` (absent, 0, 2) in `mdm-ui-core`/`mdm-linux` tests, the web store's tests and Android's `StoreActivity` tests.
- Lab: `lab-win-store-test.py` gains a policy app with two waiting updates; pictures of the button in the WinUI 3 store, light and dark.

## Security

A new local-socket action that changes something on the device (AGENTS.md "Local socket and user apps"): it may only ask for what `install_app` may ask for, for apps the held, verified policy names. Flag it for the owner's review.
