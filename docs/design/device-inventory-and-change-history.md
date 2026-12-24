# Device inventory and change history

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


The MDM keeps a current copy of every device's inventory and a permanent log of every change to it, so admins can see what a device looks like now, what it looked like on any past date, and when each app version arrived or left.

**What is collected:**

| Section | Examples |
| --- | --- |
| Hardware | Model, serial, CPU, memory, disks, TPM, battery health, MAC addresses |
| Operating system | Version, build, patch level, installed updates, last boot |
| Apps | Name, version, publisher, install date, install source, size; managed (from the catalog) or unmanaged |
| Security state | Disk encryption, firewall, antivirus, compliance per setting |
| Security tools | Anti-malware, EDR, SIEM and log agents, vulnerability scanners and NAC clients: product, version, running, protection on, signature version and date, out-of-date flag |
| Container engines and Kubernetes | Engines (Docker, Podman, containerd, CRI-O, LXC, LXD, Incus, systemd-nspawn, Apptainer; version, rootful or rootless, Docker Desktop, Rancher Desktop, Podman machine and its VM) with their containers (name, image, state, ports, created, project or pod) and images (tags, size); Kubernetes clusters with their nodes, Helm apps, workloads and pods |
| Network and certificates | Wi-Fi profiles, IP addresses, installed CA and client certificates with expiry |
| Users | Local accounts, signed-in and primary user |
| MDM state | Agent version, policy revision, management mode, last check-in |

**Hardware details, where the platform makes them available:**

| Component | Windows (WMI/CIM) | Linux | Android |
| --- | --- | --- | --- |
| System | Maker, model, serial, BIOS/UEFI version and date, motherboard, Secure Boot state | DMI data from `/sys/class/dmi/id` (maker, model, serial, firmware), Secure Boot state | Maker, model, device and board names; serial and IMEI on fully managed and company-owned devices only |
| CPU | Model, cores, threads, speed | Model, cores, threads, flags | CPU architecture, core count |
| Memory | Total, plus each module: slot, size, speed, maker, part number | Total, plus modules via `dmidecode` (root) | Total memory |
| Storage | Each disk: model, serial, size, type (SSD/HDD/NVMe), health status; volumes and free space | Each disk via `lsblk` and sysfs; SMART health for SATA and NVMe; volumes and free space | Internal storage total and free; SD card if present |
| Graphics and displays | GPUs and driver versions; connected monitors (model, serial) | GPUs via PCI list; monitors from EDID | Screen size, resolution, density |
| Network hardware | Adapters, MAC addresses, Wi-Fi and Bluetooth chips | Adapters and MAC addresses | Wi-Fi MAC (fully managed), SIM and carrier (fully managed) |
| Security chips | TPM version, maker, firmware, ready state | TPM presence and version | Hardware-backed key store, StrongBox if present |
| Battery | Design vs full-charge capacity (health %), cycle count where reported | Capacity, health and cycles from power-supply sysfs | Health, temperature, charge cycles (Android 14+) |
| Peripherals (optional) | USB and PCI devices | USB and PCI devices | n/a |

- **Missing data is normal:** fields a platform, OS version or management mode doesn't expose are recorded as "not available", not as errors. VMs report virtual hardware.
- **Component tracking:** memory modules, disks, monitors and batteries are stored as separate components (`device_hardware` table: type, slot, model, serial, capacity, first seen, last seen), so a swapped disk or added memory module shows as its own change in the device timeline.
- **Serial numbers and hardware names** (20 Dec 2026, contract §44.7, `mdm_core::firmware`): many makers leave a placeholder such as `Default string` as the system serial number. The agent then reports the mainboard's serial number, or the system UUID when that is a placeholder too, and says which in `serial_source`. The console shows it under the serial number. `product_name` is the name people know (`Venus series`, `ThinkPad X1 Carbon Gen 9`).
- **Hardware alerts:** disk health warnings, battery health below a threshold (default 70%), a changed system serial or motherboard, a removed TPM, or Secure Boot turned off.
**Security tools** (inventory section `security_tools`, catalog `schema/inventory/security-tools.json`):

- **What is found:** anti-malware (Microsoft Defender, Trend Micro, CrowdStrike, SentinelOne, Sophos, ESET, Kaspersky, Trellix, Bitdefender, ClamAV and others), EDR sensors, SIEM and log agents (Splunk, Wazuh, Elastic, QRadar WinCollect, NXLog, Azure Monitor, Sysmon, osquery), vulnerability scanners (Tenable, Qualys, Rapid7) and NAC clients (Cisco Secure Client/ISE posture, Forescout, ClearPass OnGuard, FortiClient, Ivanti). The catalog is data: adding a product needs no code change.
- **Windows:** every product registered in Windows Security Center (on/off and "definitions out of date" flags, client editions), `Get-MpComputerStatus` for Defender (real-time protection, passive mode, tamper protection, signature version and date), and the catalog's services with the version of their binary. Unknown products registered in Security Center are still listed.
- **Linux:** the catalog's systemd units (running or not) and packages (version), `mdatp health` for Defender for Endpoint, and the build date of ClamAV's `daily` database.
- **Android:** installed security apps by package name; other apps can't read their state, so running and signatures are "not reported".
- **Signatures:** stale when the product says so or when older than a limit (default 7 days, chosen per view). Products that don't expose their definitions show "not reported".
- **Fleet view:** coverage per platform (devices running anti-malware, EDR, SIEM, vulnerability scanning and NAC), products with device counts, versions and stale signatures, and lists of devices without a category. Devices whose agent doesn't report security tools (an older release, or the last release for an older OS) are counted as "not reporting", never as unprotected or non-compliant.

**Container engines** (inventory section `containers`, Windows and Linux agents; `mdm_core::containers`; agent `containers.rs`, `containers/runtimes.rs`, `containers/kubernetes.rs`):

- **Docker and Podman:** each engine with its version, API version, how it runs (`service`: the system engine; `user`: a rootless engine of one account; `docker_desktop`; `rancher_desktop`; `podman_machine`), rootless or rootful, the VM it runs in (`wsl`, `hyperv`, `qemu`), the low-level runtimes it offers (`runc`, `crun`, `runsc`, …) and, where the engine says, its OS, kernel, storage driver, processors and memory. Every container, running or not (name, short ID, image, image ID, state, published ports as `docker ps` shows them, created, compose project or pod) and every image (short ID, tags, size, created). Stopped Podman machines and an installed but stopped Docker Desktop or Docker service are listed with `running: false`.
- **Other runtimes** (15 Dec 2026):

  | Runtime | How it is read | What is listed |
  | --- | --- | --- |
  | containerd: the system's own, the one k3s, RKE2, MicroK8s or k0s brings, rootless (nerdctl), on Windows | `crictl` for Kubernetes' namespace, else `nerdctl`, else `ctr` | Containers of every namespace and images. Docker's own namespace (`moby`) is left out: Docker lists it |
  | CRI-O | `crictl` | Running containers and images |
  | LXD, Incus | Their REST API on the local socket | Containers, virtual machines and images of every project |
  | LXC (also Proxmox VE's containers) | `lxc-ls` | Containers with their state |
  | systemd-nspawn | systemd's files under `/run/systemd/machines` and `/var/lib/machines` | Machines with their state |
  | Apptainer, SingularityCE | The program's version | The engine only: it keeps no list of containers |

- **Kubernetes** (15 Dec 2026): each cluster with its distribution, version, whether it runs, and whether this device is a control plane node (`server`) or a `worker`.
  - *This device is a node* (Linux): k3s, RKE2, kubeadm, MicroK8s, k0s, MicroShift, Canonical Kubernetes, EKS node images, minikube without a driver, and any other kubelet with its configuration on the host. On a control plane node the agent asks the cluster with `kubectl get`: nodes, deployments, stateful sets, daemon sets and cron jobs (state, ready count, images, ports), pods that haven't finished (state, reason, node, what made them) and Helm releases (chart, version, status). The lists are the whole cluster's. A worker node can't ask, so it reports only that it is one.
  - *The cluster runs inside something on this device*: kind, k3d and minikube by the labels of their node containers, minikube's profiles, Docker Desktop's and Rancher Desktop's Kubernetes. Nothing inside them is asked, so they have no workloads or Helm apps here.
- **Read-only, and never wakes anything:** the agent never starts, stops, pulls or removes anything. A socket or named pipe is used only while its engine's process runs, because `docker.socket`, LXD's and Incus' sockets are systemd-activated and a connection would start the daemon. Rootful Podman is read only when its store `/var/lib/containers/storage` exists (otherwise just `podman --version`), rootless Podman only for accounts whose runtime directory `/run/user/<uid>/libpod` exists, rootless containerd only while that account's containerd runs, both through `runuser`. On Windows the engine pipes (`docker_engine`, `dockerDesktopLinuxEngine`, `dockerDesktopWindowsEngine`, `podman-<machine>`, `containerd-containerd`) exist only while their engine runs; Podman machines are read from each profile's machine configs, so stopped ones show too. An engine that a user runs inside their own WSL distribution is not visible to the service. Every command ends after a minute (`timeout`), and `kubectl` requests after 20 seconds.
- **What never leaves the device:** environment variables, arguments, mounts, an LXD instance's configuration, and anything in a Kubernetes secret. Helm keeps a release's values, which may hold secrets, in such a secret: the agent asks for a table of the secrets' labels (`kubectl get secrets,configmaps -l owner=helm --show-labels`), never for their content or JSON. The chart's name and version come from the labels charts put on their workloads, so they are missing where a chart sets none.
- **Programs run as root:** the runtimes' own tools, from the system's program folders or the distribution's own, and `kubectl` only with the administrator's kubeconfig the distribution keeps for root. Never a kubeconfig from a home folder, since such a file can name a program to run. On Windows containerd's tools run only from `C:\Program Files\containerd`.
- **A cluster that doesn't answer isn't empty:** when one list doesn't come, none is taken, and the engine or cluster is reported with `answered: false` and the lists of the last report (kept in `containers-last.json` in the agent's state folder). So a k3s that restarts doesn't look as if every app was removed.
- **Stable values only:** the container state (`running`, `exited`), not the "Up 3 hours" status text, so the section's hash changes only when something changed. The change log has one item per engine (`engine:<key>`), container (`container:<engine>/<name>`), image (`image:<engine>/<id>`), cluster (`cluster:<key>`), node (`node:<cluster>/<name>`), workload (`workload:<cluster>/<namespace>/<kind>/<name>`) and Helm app (`helm:<cluster>/<namespace>/<name>`). Pods and their containers are listed but not in the change log: their names change with every restart, and build jobs would fill it.
- **Bounds:** at most 50 engines and clusters, 1,000 nodes, 2,000 containers, images, workloads and pods, 500 Helm apps and 64 ports per container per device. The agent cuts the lists so that the section stays under 900 KB (the server refuses more than 1 MB) and says so with `truncated`.
- **Older agents and servers:** agents before this section never send it; the console shows nothing for them (no section), never "no containers". A new agent leaves the section out of enrollment and drops it when an older server refuses the report with `400`; servers since the security tools inventory ignore sections they don't know. Agents before 15 Dec 2026 report Docker and Podman only and leave `clusters` out; an older server keeps the new lists without showing them or their changes. Inventory sections are not part of the frozen `/device/v1` contract (`docs/contracts/v1.md`): the report's `sections` map is open and must-ignore.
- **Console:** the device page's inventory shows a **Containers** section: clusters with their nodes, Helm apps, workloads and pods, then engines, containers and images in searchable tables. `mydm-agent inventory containers` prints what a device would report.
- **Later:** a fleet view (engines and images across devices, e.g. which devices run an image with a known vulnerability), and compliance conditions on engines (e.g. Docker Desktop not allowed). Runtimes left out: the CRI plugin inside Docker (`cri-dockerd` shows as Docker), Kata and gVisor (listed as low-level runtimes of their engine), and rkt, which ended in 2020.

- **Hardware reports:** fleet views by model, age (from BIOS date or first seen), memory, disk type and battery health, useful for replacement planning.

**How it is collected:**

- The agent sends a full inventory at enrollment, then only the sections that changed, checked by a hash per section, so daily reports stay small.
- Android tells the agent when an app is installed, updated or removed. The agent asks for a sync 20 to 60 seconds later; Android may add some delay of its own (63 and 101 seconds in all on the emulator, 20 Dec 2026). The sync sends the changed list and checks the policy again, so a required app somebody removed comes back. Without a running agent process (no push connection) the 15-minute sync finds the change.
- App changes are reported as they happen: Windows watches the uninstall registry keys, Linux hooks into dpkg and rpm, Android listens for package added, updated and removed events.
- A full rescan runs daily and on admin request, catching anything the event hooks missed.
- Offline devices queue their changes and send them later, each with the time it happened on the device and the time the server received it.
- BYOD work profiles report only work apps and basic device facts, never personal apps.

**How it is stored:**

- **Current copy:** one row per device per section, plus a `device_apps` table with one row per installed app (app key, name, version, publisher, source, first seen, last seen).
- **Change log:** `inventory_changes` records every add, remove and change with device, time, section, item, old value and new value. It is append-only and partitioned by month.
- **Only real changes:** free disk space, the order in which a device lists its addresses, and other figures that move by themselves update the current copy but write no change (contract §44.4, "What counts as a change"). A new inventory field that moves by itself needs its line in `mdm_core::inventory::comparable`.
- **App identity:** each app gets a stable key (MSI product code, package name or Android package) so versions of the same app line up over time and match the catalog.
- **Past inventories** (as built, owner approved 9 Dec 2026; contract §44.2): instead of monthly snapshots plus the change log, the server keeps the full value of a section every time it changes (`inventory_section_versions`), so the inventory on any past date is the newest copy of each section before it. The change log alone can't always rebuild a section exactly (fields outside its items, list order). Copies older than `inventory.retention_days` (default 730) are dropped by the nightly cleanup, keeping the newest one of each section before the limit.
- **Retention:** changes are kept 2 years by default, set per tenant.

**What admins can do with it:**

- **Device timeline:** "Chrome 130 → 131 on 20 Nov", "memory 8 → 16 GB", "disk encryption turned off", with who or what caused it where known (MDM install, user, OS update).
- **Fleet questions:** which devices ran a given app version on a given date, when an app first appeared, how many copies of a paid app are installed, which apps are unmanaged.
- **As-of view:** a device's full inventory as it was on any past date (built: `GET /api/v1/devices/{id}/inventory?as_of=`, the console's **As it was on** field; contract §44.3).
- **Alerts and webhooks:** `inventory.changed` events with filters, for example a new unmanaged app, a blocked app found, or a changed serial number or disk, which can mean tampering.
- **Export:** CSV and the REST API, filtered by group, platform, app or date range.
