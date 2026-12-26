# Container hosts and GitLab runners

Turn a Linux or Windows machine into a container host, and a Linux one into a GitLab Runner that starts a pod for every job.

<!-- toc:begin -->
**Contents**

- [What there is](#what-there-is)
- [A Linux host with k3s](#a-linux-host-with-k3s)
  - [Updating k3s](#updating-k3s)
- [A GitLab Runner on k3s](#a-gitlab-runner-on-k3s)
  - [Jobs](#jobs)
  - [Rolling the token](#rolling-the-token)
- [Other apps on k3s](#other-apps-on-k3s)
- [Updating Helm apps you installed yourself](#updating-helm-apps-you-installed-yourself)
- [A Windows host](#a-windows-host)
- [Docker, Podman and build tools on the machine](#docker-podman-and-build-tools-on-the-machine)
- [Taking it off again](#taking-it-off-again)
- [Lab run](#lab-run)
- [When something waits](#when-something-waits)
<!-- toc:end -->

## What there is

| Template | Where | What it does |
| --- | --- | --- |
| **Container host with k3s (Linux)** | Policies, Start from a template | Runs a single-node Kubernetes (k3s) and sets the kernel limits container hosts need |
| **GitLab Runner on k3s (Linux)** | Policies, Start from a template | Add-on: a GitLab Runner on that k3s, with the build tools in the job image |
| **Container host with k3s and Docker (Windows)** | Policies, Start from a template | First settings for Rancher Desktop: the Docker engine and k3s |
| **Container host tools (open source)** | Apps, templates | Installs WSL and Rancher Desktop on Windows; Docker on Ubuntu and Debian; Podman on Rocky, Alma and RHEL |
| **Build tools (open source)** | Apps, templates | Add-on: compilers and build tools on the machine itself |

**About scaling.** GitLab's Docker Autoscaler executor creates and deletes whole virtual machines through a cloud or a hypervisor plugin, so it has nothing to scale on a single host. On k3s the runner does the same job with pods: one is made when a job waits and removed when it ends, up to the limits you set.

## A Linux host with k3s

Needs a Linux with systemd, x64 or arm64, at least 2 processors and 2 GB of memory (more for build jobs).

1. Download `k3s` (x64) or `k3s-arm64` from the [k3s releases](https://github.com/k3s-io/k3s/releases) and compare its SHA-256 with the release's list.
2. Policies, **New policy**, **Start from a template**, **Container host with k3s (Linux)**.
3. In the setting **Kubernetes (k3s)**, upload the program and type its version, e.g. `v1.37.3+k3s1`. Publish and assign the policy to the hosts' group.

The device checks that the file is for its processor and says the version you typed, starts k3s as a service and shows **Pending** until it runs. Then it keeps it running.

- **Devices without internet:** also upload `k3s-airgap-images-amd64.tar.zst` (or `-arm64`) of the same release.
- **Rocky, Alma and RHEL with SELinux enforcing:** install `k3s-selinux` first ([k3s documentation](https://docs.k3s.io/advanced#selinux-support)). The device says so if it is missing.
- **CIS hardening templates** turn packet forwarding off, which Kubernetes needs. Take those values out of the policies for these hosts.
- **A k3s you installed yourself** is left as it is; the setting then reads **Unsupported**. Apps, such as the runner below, work on it.
- **Processors:** one policy holds one program, so x64 and arm64 hosts need a group each.

### Updating k3s

Upload the new program and change the version. Kubernetes goes up one minor version at a time (1.36, then 1.37) and never back; the device refuses other steps and names the next one. Running containers stay up while k3s restarts. The update waits for business hours and install plans like any other.

## A GitLab Runner on k3s

1. In GitLab, create a runner (group, project or admin area, **New runner**) and copy its token, which starts with `glrt-`.
2. Make a policy from **GitLab Runner on k3s (Linux)**. In **Values**, put your GitLab's address in `gitlabUrl` and choose `concurrent`, the most jobs at once. Publish and assign it to the hosts' group.
3. The device shows **Pending**, waiting for the Kubernetes secret `gitlab-runner-token`. On the host, run this once and paste the token when it waits (it isn't shown and doesn't land in the history or the process list):

```bash
read -rs T; printf %s "$T" | sudo k3s kubectl create secret generic gitlab-runner-token -n gitlab-runner --from-literal=runner-registration-token= --from-file=runner-token=/dev/stdin; unset T
```

At its next round the device installs the runner, which then appears online in GitLab. The setting is **Compliant** once its pod runs.

**Never put the token in the values.** Everyone who may view policies can read them. MyDM refuses values that hold a GitLab token, and never reads the secret: it only looks at the names of its entries.

### Jobs

- A job without an `image:` runs in `buildpack-deps:trixie`, which has GCC, make, Git, Python and common libraries. Name another image in `.gitlab-ci.yml` for other tools.
- Jobs don't see programs installed on the host, so the **Build tools** template isn't needed here.
- Jobs run without elevated rights (`privileged = false`), so Docker-in-Docker doesn't work. Build images with [Buildah or BuildKit without root](https://docs.gitlab.com/ci/docker/using_buildah/), or turn it on only for runners whose projects you trust: a privileged job can take over the host.
- Limits: `concurrent` in the values, and the most pods in the namespace under **Limits**. Keep the second above the first, because the runner is a pod too.

### Rolling the token

Create a new runner token in GitLab, delete the secret and make it again, then restart the runner:

```bash
sudo k3s kubectl -n gitlab-runner delete secret gitlab-runner-token
sudo k3s kubectl -n gitlab-runner rollout restart deployment gitlab-runner
```

(with the command of step 3 in between).

## Other apps on k3s

**App on Kubernetes (Helm chart)** installs any Helm chart: its repository, name and version, its values, limits for the namespace and the secrets it waits for. For devices without internet, upload the chart as a `.tgz` file (700 KB at most). Give each app a namespace of its own.

**Seeing what runs:** the device's page, Inventory, **Containers** lists the k3s cluster with its nodes, its Helm apps with their chart version and state, its workloads and the pods that run now, build jobs included. That also works for a k3s and apps you installed yourself, and for other Kubernetes distributions ([Web admin guide](WEB-ADMIN.md#devices)).

## Updating Helm apps you installed yourself

MyDM can update a Helm app that is already on a cluster, such as a GitLab Runner installed with `helm install`, and keep the settings it was installed with. The device has to run the cluster's control plane (k3s, RKE2, k0s, MicroK8s, kubeadm).

1. **Track.** Open the device, **Inventory**. **Helm apps** lists every app with its chart and version. **Track** watches the publisher's own chart repository for new versions and changes nothing on the device. For a chart MyDM doesn't know, add its repository under **Settings → App feeds** (kind **Helm chart repository**) and track the chart on its feed page.
2. **Manage.** Choose the policy and where updates come from. The app stays on the version it runs.
3. **Approve.** New versions wait out the quarantine and then for you, on the app's page under **Apps → App updates**. From there the rules are the same as for other apps: rollout per group, pins, business hours, roll back.

What happens on the device:

```mermaid
stateDiagram-v2
  [*] --> Waiting: an approved version reaches the device
  Waiting: Pending
  Waiting --> Updating: business hours allow it, no job runs
  Updating --> Compared: ready in time
  Updating --> Back: not ready in time, or an error
  Updating --> Back: interrupted by a power cut
  Compared --> Compliant: the settings are the same
  Compared --> Back: they differ
  Back: Failed, the old version runs
  Back --> Waiting: Try again, or a newer version
```

- **Your settings** stay in the cluster. The new version gets its chart's own defaults with your values on top, and the device compares them before and after. MyDM never shows, stores or reports them.
- **Release notes matter.** A value that the new chart renamed or dropped no longer has an effect, and nobody can detect that in every case. Automatic approval, if you choose it for an app, therefore never takes a new major chart version.
- **Running jobs:** an update can wait while pods with a label run. For GitLab Runner the label `job.runner.gitlab.com/pod` is filled in, so a running job isn't cut off. After 24 hours it goes ahead (`wait_hours`).
- **Going back** restores the app, not the data: a database that a new version converted stays converted.
- **Try again:** raise **Attempt** in the app's setting and publish.
- An app that belongs to k3s' own Helm controller, the **GitLab Runner on k3s** template included, or to Flux is refused: update it there.
- The cluster still downloads the container images a chart names, so it needs to reach their registry.
- Removing the setting leaves the app running as it is.

Devices run the updates with a Helm that MyDM's staging downloads from get.helm.sh within a few minutes of the first chart being tracked. Until it has, **Manage** says so and publishes nothing; try again a little later. Where staging can't reach get.helm.sh, tick **Use the device's own Helm** (`--use-device-helm` on the command line): the device then needs Helm 3.14 or newer.

On the command line: `mydmctl devices helm-apps <device>` and `mydmctl devices manage-helm-app`.

## A Windows host

Windows 10 2004 or later, or Windows 11, x64, with virtualization on in the firmware.

1. WSL needs the Windows feature Virtual Machine Platform. Run this once on the devices, e.g. from the script library, and restart them:

   ```powershell
   dism /online /enable-feature /featurename:VirtualMachinePlatform /all /norestart
   ```

2. Add the **winget community** feed, then apply the application template **Container host tools** to the group (Apps, templates). It installs WSL and Rancher Desktop.
3. Make a policy from **Container host with k3s and Docker (Windows)** and assign it to the same group **before** anyone starts Rancher Desktop: these are first settings, read once per person.

What Windows can't do:

- The cluster and the Docker engine belong to the signed-in person and stop when they sign out. For a host that always works, use a Linux machine or VM.
- Linux containers only, and one node: it can't join a Linux cluster as a worker.
- The runner policy is for Linux hosts. On Rancher Desktop, install GitLab's chart by hand with `helm`.

## Docker, Podman and build tools on the machine

Apply **Container host tools** or **Build tools** to a group like any [application template](APP-STORE.md#application-templates). Their packages are **installed**, not offered, once their first version has passed the quarantine. A newer copy is left alone, and nothing is removed when the policy goes.

| | Ubuntu 24.04, 26.04 | Debian 13 | Rocky, Alma, RHEL 9 | Windows |
| --- | --- | --- | --- | --- |
| Containers | Docker, Buildx, Compose | Docker, Buildx, Compose | Podman with the `docker` command, Buildah | Rancher Desktop |
| Build tools | GCC, make, Clang, CMake, Ninja, Git, Python | the same | the same without Ninja | Git, CMake, LLVM, Python |

x64 only. Add the feed presets the preview names (for Ubuntu also **universe** and **updates (universe)**). Packages they depend on come from the device's own repositories.

Microsoft's build tools for Visual C++ aren't in the template: they need a licence, gigabytes from the internet and a choice of parts.

## Taking it off again

| Remove | What happens |
| --- | --- |
| The runner's policy | The runner is uninstalled and its namespace goes, with the token in it. Delete the runner in GitLab too |
| The k3s policy | The cluster stops with everything on it and the program is removed. Its data in `/var/lib/rancher` stays and is used again if k3s comes back, unless **Delete the cluster when this setting goes** was on |
| Both at once | The runner goes first, then k3s |

## Lab run

`server/deploy/lab-linux-k3s-test.py` runs this guide's Linux steps on a lab VM against a branch test server (`sh server/deploy/lab.sh up k3s`, with a second agent copy, a snapshot taken first). On Ubuntu 24.04 it passed 19 of 19 checks (15 Dec 2026): k3s from the content store, the runner waiting for its secret, the chart installed with a stand-in secret that registers nowhere, and everything removed again. The runner stays at 0 of 1 ready there, since a stand-in can't register with GitLab.

## When something waits

| The device says | Do this |
| --- | --- |
| upload the k3s program and name its version | Step 3 of [A Linux host with k3s](#a-linux-host-with-k3s) |
| waiting for the Kubernetes secret … | Step 3 of [A GitLab Runner on k3s](#a-gitlab-runner-on-k3s) |
| … isn't installed yet | The chart failed or is still downloading: `sudo k3s kubectl -n kube-system logs job/helm-install-gitlab-runner` |
| not running yet: gitlab-runner 0/1 | `sudo k3s kubectl -n gitlab-runner logs deployment/gitlab-runner`: usually a wrong address or token |
| SELinux is enforcing | Install `k3s-selinux` |
| k3s was installed outside MyDM | Nothing: apps still work on it |
