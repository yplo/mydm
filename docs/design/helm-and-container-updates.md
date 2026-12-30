# Helm app and container updates

**Approved by the owner, 20 Dec 2026** ("Approve", with the recommendations below). Each step that changes devices (2 and 3) still gets the security review of its code before it merges. Asked for by the owner that day: manage and upgrade Helm apps that are already on a device, and update containers the way Watchtower does, "but obeying the app update rules".

It builds on the container inventory of `feature/container-runtimes` (clusters, Helm apps, workloads, containers and images; read-only), which merges first and isn't changed by this.

<!-- toc:begin -->
**Contents**

- [What exists today](#what-exists-today)
- [Decisions](#decisions)
- [The app update rules](#the-app-update-rules)
- [One app, every form](#one-app-every-form)
- [Finding updates](#finding-updates)
- [Helm apps](#helm-apps)
- [Containers](#containers)
- [Security](#security)
- [Older agents and servers](#older-agents-and-servers)
- [Build steps](#build-steps)
- [Decided with the approval](#decided-with-the-approval)
<!-- toc:end -->

## What exists today

| Part | Today | Missing |
| --- | --- | --- |
| Helm apps | `linux.k3s_app@1` installs and upgrades a chart that MyDM put there ([design](container-hosts-and-build-runners.md)) | A chart someone installed by hand: the setting knows only its own values, and uninstalls the chart when it is dropped |
| New chart versions | An admin types the version | Finding them |
| Containers | Listed with their images | Knowing that an image is outdated, and replacing it |
| Update rules | Complete for packages ([app lifecycle](app-lifecycle-and-internal-app-store.md)) | Charts and images as kinds of package |

## Decisions

| Question | Proposal | Why |
| --- | --- | --- |
| Own rules for containers? | No. Charts and images become **tracked apps** with upstream versions | One set of rules, one place to approve, as the owner asked |
| Who asks the registries | Staging only | Only staging calls the internet (AGENTS.md §7); it works air-gapped, and devices don't run into registry limits |
| What runs on the device | Only the approved digest, from MyDM's content store | A tag can point at something else a minute later |
| Which apps | Only those an admin picks with **Manage** | Watchtower's default, every container, breaks databases and pinned apps |
| Existing values and environment | Stay on the device, never in a policy or a report | They hold passwords and tokens |
| When management stops | The app keeps running as it is | MyDM didn't install it |
| First platforms | Linux: k3s and other clusters whose control plane is the device, Docker, rootful Podman | Docker Desktop, Rancher Desktop and rootless engines belong to a signed-in person |

## The app update rules

Nothing here is new. Each rule is the existing code, reached because a chart or an image is an ordinary upstream version.

| Rule | For charts and images |
| --- | --- |
| Quarantine | From the chart's `created` date, or for an image from when staging first saw the digest behind the tag (an image's own date can be anything). At least `min_watch_hours` either way |
| Withdrawn | The version left the chart index, or the digest can no longer be fetched |
| Approval | Manual or automatic per tracked app. Automatic waits for a person when the registry or repository host changes |
| Malware scan | `scan.mode` on the downloaded chart or image archive |
| Rollout | Automatic or manual per group, extra days, pins, trial groups and stages, halt |
| Urgent release | Skips the quarantine for one version, as today |
| Blocked apps | A blocked chart or image is never offered; this doesn't stop one that runs |
| Business hours and activity | `schedule::check` before the change; a held update is `pending` |
| Install plans | `install_plan::held_setting`; two new item kinds, which older readers take as `unknown` |
| Downgrades | Never by the engine; an admin rolls back |
| Cleanup | Retired versions leave the content store by the nightly cleanup; both settings name their files in `…sha256` fields |

```mermaid
stateDiagram-v2
  [*] --> Quarantined: staging sees a new version or digest
  Quarantined --> Withdrawn: gone from its source
  Quarantined --> Ready: the waiting period is over
  Ready --> Approved: admin, or automatic approval
  Ready --> Rejected: admin, or a detection
  Approved --> Held: rollout reaches the group
  Held: pending on the device
  Held --> Updating: business hours and plan allow it
  Updating --> Running: healthy
  Updating --> RolledBack: not healthy in time
  RolledBack: failed, the old version runs
```

After a rollback the device doesn't try the same version again until an admin presses **Try again** or a newer one arrives. Rollbacks count toward the existing automatic halt.

## One app, every form

Asked for by the owner, 20 Dec 2026: the Helm chart, the container and the ordinary package of an app belong together in app management. The catalog already groups one app across feeds (`mdm-api/src/app_family.rs`, "One app, several platforms" in [app lifecycle](app-lifecycle-and-internal-app-store.md)); charts and images become two more places a member can come from. GitLab Runner is then one entry:

| Form | Source | Followed as |
| --- | --- | --- |
| Windows and Linux package | winget, apt, dnf | package ID |
| Helm chart | `https://charts.gitlab.io` | `gitlab-runner` |
| Container image | Docker Hub or GitLab's registry | `gitlab/gitlab-runner` |

- **On the app's page:** every form with its versions, and the devices that have it, as a package, a Helm app or a container. A filter **Form** (package, Helm, container) sits beside the platform filter (built: the catalog list, `console/src/apps.tsx` `formOf`, 29 Dec 2026).
- **Each form keeps its own** versions, quarantine, approval, rollout and blocks, as groups work today. A chart has a version of its own (chart 0.95.2 holds GitLab Runner 19.6.2), so the page shows both, and approving the package never approves the chart or the image. An approval dialog may offer the other forms, ticked by the admin.
- **Only the publisher's own copy groups by itself** (owner, 20 Dec 2026). `schema/app-families/known.json` gets the keys `helm` and `oci`, each naming the exact repository address and chart, or registry and image, that the app's publisher documents. An app may have several: GitLab Runner is `docker.io/gitlab/gitlab-runner` and `registry.gitlab.com/gitlab-org/gitlab-runner`. The address is compared in full, after writing out Docker's short forms (`nginx` is `docker.io/library/nginx`).
- **Every other copy stays an entry of its own**, with its full address and the mark **Not the official copy**: repackaged images and charts (other people's, Bitnami's), forks, and mirrors in your own registry. Matching by plain name, which groups packages today, is never used for charts and images, not even as a suggestion. An admin can still group one by hand (`apps.family`), and it keeps its mark.
- **An app whose official copy isn't listed** isn't grouped until it is added to the file; the console then says "official copy not known", not that a copy is unofficial.
- **Helm and its images:** an image that a Helm app brought counts as part of that app, not as a second install, and is updated only through the chart.
- **App control** rules of a package don't cover its container form; the page says so.

## Finding updates

Two feed kinds, read by `mdm-feeds` under the existing network rules:

- **`helm`**: a chart repository's `index.yaml`, or charts in an OCI registry. Checked by the index's SHA-256; a provenance file is checked where the feed names a key.
- **`oci`**: a container registry (Docker Hub, `ghcr.io`, `quay.io`, GitLab, private). Token sign-in, with the credential sealed to staging as for other feeds. Staging asks for the digest of a tag with `HEAD`, which Docker Hub doesn't count as a pull, and downloads an image only when its version is approved.

A tracked image follows one of two things: **one tag** (`latest`, `17`), where every new digest is a version, shown by the image's `org.opencontainers.image.version` label or its date, or **the newest version** of a pattern (`17.x`), where the tags are versions: `17.1` moves to `17.2` by itself under automatic approval. Only tags of the same shape count (`17.2-alpine` for `17.1-alpine`), pre-releases only where the tracked app takes them, and a pattern stays within its major version unless an admin changes it.

Signatures (cosign) are checked when the feed names a key. Without one, the digest proves only that the device got what staging got.

**Track works out what to follow** (owner, 20 Dec 2026: "It should be able to smartly check and upgrade tags or helm versions"): from the tag a container runs. A tag that is a version (`17.1-alpine`) gives the pattern of its major version and shape (`17.x-alpine`); one that isn't (`latest`, `stable`) is followed itself, by digest. The admin sees the choice and can change it. A chart needs no choice: its versions are compared as versions, and a new major one waits for a person.

**Track** on a container or Helm app of the device page tracks it, and **Apps → Feeds** adds one from a registry or repository. Tracking changes nothing on devices: it finds versions and shows which devices run which. Only **Manage** lets MyDM update the app.

The device page and **Apps → Updates** then show "update available" for Helm apps and containers whose source is tracked. An image that isn't tracked says so, never "up to date".

## Helm apps

Setting `linux.helm_release@1`: `cluster`, `namespace`, `name` (the release), `chart`, `version`, `mdm` (the chart's `sha256`, `size`, `app_id`, and Helm's own program), `timeout_minutes` (10), `wait_for_jobs`.

1. **Manage** in the console makes the setting from the inventory, with the version that runs now, so publishing it changes nothing.
2. The agent checks that the release exists, its chart has the same name, and nothing else owns it: a `HelmChart` object of k3s, Argo CD or Flux. Otherwise it fails with the owner's name and touches nothing.
3. It runs `helm upgrade` with the chart file, keeping the release's values in the cluster, waiting until everything is ready and rolling back by itself when it isn't. Helm comes from the content store, like k3s.
4. **Keeping the settings** is the main goal (owner, 20 Dec 2026). The upgrade runs with `--reset-then-reuse-values`: the new chart's own defaults, with the values the person set on top. Not `--reuse-values`, which keeps the old chart's defaults too, so a template that needs a new option fails or runs without it. A value the new chart renamed or dropped no longer has an effect, which can't be found out in every case: the approval links to the app's own page, and a new major chart version is never approved automatically. The agent compares a hash of the person's values before and after, in memory only, and rolls back when they differ.
5. Values are never logged or reported. Errors are cut to Helm's own message, since a template error can quote a value.

`wait_for_jobs` holds the upgrade while pods with a given label run. For GitLab Runner this keeps running jobs from being cut off; which label its job pods carry has to be checked in the lab.

The cluster still pulls the **images** a chart names from their registry. Offline clusters need those images loaded too: planned with the image step as an offline image cache (staging downloads each approved image once into the content store, the agent loads it into the engine or cluster).

## Containers

Setting `linux.container_update@1`: `engine`, `name`, `image` (as the container names it), `mdm` (`digest`, the archive's `sha256` and `size`, `app_id`), `health_seconds` (60), `keep_old_image` (on), `edit_compose` (off).

How a container was made decides how it is replaced:

| Made by | Replacement |
| --- | --- |
| Compose | The image is loaded under the tag the project names, then Compose recreates that service without pulling. A project that names a fixed version only shows the update, unless **Change the tag in the Compose file** is on (below) |
| systemd (Quadlet, `podman generate systemd`) | The image is loaded under its tag and the unit restarted |
| `docker run`, `podman run` | Recreated through the engine's API as below |
| Kubernetes | Refused: that is a Helm app or a workload of someone's manifests |
| Swarm | Shown, not updated |

**Change the tag in the Compose file** (`edit_compose`, off by default; owner's question about version tags, 20 Dec 2026): the agent changes only the tag in the service's `image:` line, in the file Compose's own labels name. It keeps a copy first and puts it back with the old container when the update fails. It refuses, and only shows the update, when the line takes its tag from a variable, when the file isn't a plain file on the device, or when someone changed it since the container was made. A file kept in Git is better updated there, and the console says so.

Recreating one container:

1. Read its configuration and take away what came from the **old image** (environment, command, labels), so the new image's own defaults count.
2. Stop the old container and rename it. Don't remove it.
3. Create the new one with the same name, volumes, networks, ports and restart policy, and start it.
4. Wait `health_seconds`: its health check must pass, or, without one, it must keep running without a restart.
5. If not, remove the new one and put the old one back under its name.

The undo record (names and IDs only) is written before step 2, so a crash or power cut in between ends with the old container back. A container started with `--rm`, or with anonymous volumes, is refused with the reason.

**Databases:** a rollback brings back the program, not the data. A new major version may have changed the files on the volume. So a pattern never crosses a major version by itself, and the **Manage** dialog says so.

## Security

Security path: needs the owner's review.

- The agent changes running apps as root, and whoever controls a chart or an image controls what runs. What protects this: only approved, hashed files in a signed policy, `policy.edit` to publish, and the same approval rights as for packages.
- The configuration of a container is read in memory to recreate it. Its environment is never written to a file, log, report or undo record.
- A policy can't change a container's configuration: no mounts, privileges or environment in the setting. It changes the image, nothing else.
- MyDM's own server containers are refused; they have [their own update](agent-and-server-updates-from-the-console.md).

## Older agents and servers

Both settings are new types, so an older agent reports them `unsupported`, which counts as compliant. The console offers **Manage** only where the device reports the capability. Migration: two feed kinds and the columns for what an image follows, additive only. Contract section: the next free number when it is built.

## Build steps

Each is its own branch, useful alone.

1. **Show updates**: both feed kinds, tracking, "update available", and one app in every form. Nothing changes on devices.
2. **Helm apps**: `linux.helm_release@1`. Lab: k3s with the GitLab Runner chart one version behind, upgraded with its values kept; a broken chart rolled back; a release of k3s' own controller refused; a job running meanwhile.
3. **Containers**: `linux.container_update@1`. Lab: Docker, Compose, Podman with Quadlet; an unhealthy image rolled back; power cut during the replacement; no secret in any output or state file; and all of it with the internet cut off.

**Built for step 3 (29 Dec 2026, branch `feature/container-update`, contract §80):** staging downloads one platform of an approved version as a `docker save` archive (`mdm_feeds::oci_archive`; the tracked image's `prefs.platform`, set by **Manage**), and the agent (`plugins/container_update.rs`) loads it and replaces the container as above. An image loaded from an archive has no registry digest, so the agent and the device page compare the image ID (the configuration's digest), which staging records with the version. The health wait runs inside the round (at most 300 seconds). Podman's API socket is started for the round when it isn't running.

**Built for step 1 (28 Dec 2026, contract §61.4):** agents report each image's registry digests (`containers.images[].digests`), and the device page's **Containers** section and `GET /api/v1/devices/{id}/container-images` show for each container outside Kubernetes whether a tracked image names something newer, with **Track** for one that isn't tracked (it follows `Follow::suggest` of the container's tag). An image without digests is "not reported", never "up to date".

## Decided with the approval

**Order** (owner, 20 Dec 2026: "Main goal is to be able to upgrade the helm apps and keep the settings"): of step 1 only what Helm apps need comes first, then step 2; everything about images follows.

1. Helm upgrades are built before container updates.
2. New charts and images are approved by hand by default; automatic approval is a choice per app.
3. Linux only to begin with; Docker Desktop on Windows later.
