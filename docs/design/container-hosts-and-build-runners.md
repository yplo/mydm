# Container hosts and build runners

Asked for by the owner on 13 Dec 2026: templates to set up a Linux or Windows host with k3s and a Docker autoscaler, and an add-on with build tools and a GitLab Runner on k3s. Built on `feature/container-hosts`, on top of `feature/runtime-templates`. The user's side is [Container hosts and GitLab runners](../CONTAINER-HOSTS.md).

<!-- toc:begin -->
**Contents**

- [Decisions](#decisions)
- [Setting types](#setting-types)
- [Security](#security)
- [Not built](#not-built)
<!-- toc:end -->

## Decisions

| Question | Decision | Why |
| --- | --- | --- |
| Docker autoscaler | One pod per job on k3s (Kubernetes executor) | GitLab's Docker Autoscaler executor needs a [fleeting plugin](https://docs.gitlab.com/runner/fleet_scaling/fleeting/) that makes whole machines in a cloud or hypervisor; one host has none to make |
| k3s on Linux | Its own setting type, program from the content store | No package feed has it, and its install script needs the internet |
| k3s on Windows | Rancher Desktop in WSL 2 | k3s has no Windows server; a Windows worker of a Linux cluster is unsupported by k3s |
| Runner's token | Never in MyDM; the setting names the secret it waits for | Policies are readable by everyone with `policy.view`, kept forever as signed versions and sent to every device of the group |
| Docker, compilers | `desktop.runtime@1` with the kind `package` | The same rule as a runtime: at or above a version, newer left alone, never removed |

## Setting types

Both are new types for Linux, so an older agent reports them `unsupported`, which counts as compliant. Rules in `mdm_core::k3s` (checked at publish and on the device), agent code in `agent/mdm-agent/src/plugins/k3s.rs`.

**`linux.k3s@1`** — `mdm` (the program), `version`, `images_archive`, `disable`, `tls_san`, `max_pods`, `remove_data`. The agent checks the ELF header against the processor, writes `/usr/local/bin/k3s`, asks it for its version and puts the old one back when it isn't the one named. It writes `/etc/rancher/k3s/config.yaml.d/50-mydm.yaml` and `k3s.service`, each with a marker line. Steps down or over a minor version are refused; an update asks the install plan and the business hours first.

**`linux.k3s_app@1`** — `name`, `namespace`, `repo`, `chart`, `version`, `values`, `limits`, `needs`, `mdm` (an uploaded chart). The agent writes two files into k3s' manifests folder: the namespace with its `ResourceQuota`, then, once the named secrets exist, a `HelmChart` that k3s' own Helm controller installs.

```mermaid
stateDiagram-v2
  [*] --> NoCluster: setting arrives
  NoCluster: pending, waiting for k3s
  NoSecret: pending, waiting for the secret
  Installing: pending, k3s installs the chart
  Running: compliant
  NoCluster --> NoSecret: k3s runs, namespace made
  NoSecret --> Installing: secret has its entries
  Installing --> Running: every workload ready
  Running --> Installing: values or version changed
  Running --> NoSecret: secret deleted
  Running --> [*]: setting dropped, chart uninstalled
```

## Security

- **The agent has root on the cluster**, so a chart in a policy is code that runs with the rights the chart asks for. Publishing one needs `policy.edit` and the policy signature like any other setting; scripts are the nearest comparison. Namespaces of Kubernetes itself (`kube-…`, `default`) are refused.
- **Secrets:** `needs` is checked with a template that prints only the entries' names. Values that hold a GitLab token are refused at publish. This is a guard against a slip, not a scanner: other passwords in values aren't recognised, and the field says not to put them there.
- **Files** are root-only (`0600`), and the kubeconfig k3s writes is `0600` too.
- **Somebody else's k3s** (a unit without the marker, or a program without a record) is never changed, updated or removed.
- **Removal** never deletes the cluster's data unless `remove_data` says so, and a namespace only if the agent made it.

## Not built

- More than one node: joining needs a cluster token on every device, so a way to deliver secrets to devices.
- The runner's token delivered by MyDM, for the same reason.
- New k3s releases found by themselves: needs a feed kind for GitHub releases.
- Windows Server with containerd and the Windows `docker+machine` autoscaler.
- arm64 packages in the two application templates.
