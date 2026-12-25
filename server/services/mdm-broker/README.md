# mdm-broker: MQTT push

MQTT 3.1.1 over TLS for devices (`MDM_BROKER_LISTEN`, default `127.0.0.1:8883`). It only nudges: when `mdm-api` writes something a device must fetch, the writing transaction sends `NOTIFY mdm_push`, and the broker publishes a short message on the device's or group's topic; the device then syncs over HTTPS and verifies everything itself. Commands also wait in the per-device outbox, so a lost message is never a lost command.

The server is our own, built on the `rumqttc` packet codec. A device logs in with its client certificate (the same identity as the device API), and topic ACLs limit it to `mdm/v1/{tenant}/dev/{id}/cmd|msg` and its groups' `…/grp/{group}/notify` for subscribing, and its own `ack` and `status` for publishing. Never add a wildcard grant.

Command results a device publishes on `ack` are not recorded here: the broker puts those for the device's own open commands into the ingest queue, and `mdm-device` applies them as it does results sent over HTTPS (`sync::apply_acks`). None of MyDM's own agents uses the topic yet; they report over HTTPS.

<!-- toc:begin -->
**Contents**

- [Run and test](#run-and-test)
- [Configuration](#configuration)
- [See also](#see-also)
- [Modules](#modules)
<!-- toc:end -->

## Run and test

```sh
cd server
cargo run -p mdm-broker      # needs MDM_TLS_NAMES and an active server TLS CA, otherwise it waits
cargo test -p mdm-broker     # tests/broker.rs
```

Without the broker devices keep polling; nothing depends on push. It serves no HTTP routes.

## Configuration

`MDM_DATABASE_URL`, `MDM_BROKER_LISTEN`, `MDM_TLS_NAMES`, `MDM_KEK`. The port devices use is the device setting `agent.mqtt_port` (default 8883). Every variable is described in [`AGENTS.md`](../../../AGENTS.md) §5 and [`server/README.md`](../../../server/README.md); numbers an admin may change are server settings (Settings page), not variables.

## See also

Topics: [`docs/contracts/v1.md`](../../../docs/contracts/v1.md) §11. [`ARCHITECTURE.md`](../../../ARCHITECTURE.md) §9.3.

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `lib.rs` | `mdm-broker`: MQTT push for devices (PLAN.md, "Messaging and push (MQTT)"; contract §11). |
| `main.rs` | Entry point; the broker itself is in lib.rs. |
<!-- modules:end -->
