# mdm-ebpf-common: what the agent and its BPF programs agree on

Map names, the slots of the `OFFSETS` and `COUNTS` arrays, the exec modes and verdicts, and the key of the exec verdict map (`ExecKey`: file system device, inode, change time) shared by [`mdm-ebpf`](../mdm-ebpf/README.md) and the agent (docs/design/linux-enforcement-with-ebpf.md). `no_std` and without dependencies, so the BPF build and the agent's stable build both use it. A member of the server workspace with literal package fields, since the BPF build sees only `agent/`.

Changing a slot or the key changes both sides: build the programs again with the agent.

```sh
cd server && cargo test -p mdm-ebpf-common
```

## Modules

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `lib.rs` | What the kernel programs of `agent/mdm-ebpf` and the agent that loads them agree on: map names, the slots of the configuration and counter arrays, and the keys of the two maps the agent fills (docs/design/linux-enforcement-with-ebpf.md, … |
<!-- modules:end -->
