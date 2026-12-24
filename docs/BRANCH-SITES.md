# Branch sites and edges

A branch office with a slow or metered link to the MyDM server can run an **edge**: a content cache on the branch network. Devices of the branch's groups download apps, Windows updates, drivers and agent packages from the edge first, and from the server when the edge doesn't answer. Enrollment, policies, commands and reports still go to the server. This guide shows the **Sites** page, how to set up an edge, and what happens when it misbehaves. Design: [network edge and staging sites](design/network-edge-and-staging-sites.md).

**Contents**

- [How it works](#how-it-works)
- [Add a site](#add-a-site)
- [Add an edge](#add-an-edge)
- [Run the edge](#run-the-edge)
- [Watching and revoking edges](#watching-and-revoking-edges)
- [From the command line](#from-the-command-line)
- [Older agents](#older-agents)
<!-- toc:begin -->
**Contents**

- [How it works](#how-it-works)
- [Add a site](#add-a-site)
- [Add an edge](#add-an-edge)
- [Run the edge](#run-the-edge)
  - [Moving off the old edge](#moving-off-the-old-edge)
- [Watching and revoking edges](#watching-and-revoking-edges)
- [From the command line](#from-the-command-line)
- [Older agents](#older-agents)
<!-- toc:end -->

## How it works

- A **site** is a branch location: a name, the device groups at that location, and its edges.
- An **edge** is the same `mdm` image started with `MDM_ROLE=edge`. It asks the server which files its site needs (everything the site's policies reference, current agent releases, approved Windows update and driver files), downloads them ahead of time within its cache limit, and fills a miss from the server once. It serves only files its site wants.
- MyDM keeps one policy per site, `Edges: <site>`, with the setting **Content sources** (`mdm.content_sources@1`) listing the site's edges, assigned to the site's groups. You don't edit it.
- Every device checks every file against the SHA-256 in its signed policy, so an edge can't change what installs: a wrong file fails the check and the device tries the next source.
- While the link to the server is down, the edge keeps serving what it has.

```mermaid
stateDiagram-v2
    [*] --> Waiting: Add edge (join token)
    Waiting --> Active: edge joins with the token
    Active --> Unreachable: no status report
    Unreachable --> Active: reports again
    Active --> Revoked: Revoke, or bad files from enough devices
    Unreachable --> Revoked: Revoke
    Revoked --> Waiting: New join token
    Waiting --> Revoked: Revoke
```

## Add a site

Open **Settings → Sites** and choose **Add site**. Give it a name (e.g. *Branch office*) and tick the **Device groups at this site**. A group belongs to one site at most; ticking it here moves it from another site.

![The Sites page with the demo branch office](images/console-sites.png)

## Add an edge

On the site, choose **Add edge** and give:

- **Edge name**, for the console;
- **Edge address**: the address devices at the branch download from, e.g. `http://edge.branch.example:8081` or `https://…`.

The console shows a **join token** once, with **Copy**. It works once and expires after 24 hours (**Settings → Content → Edge join token lifetime**). If it is lost or expired, choose **New join token**; the edge's old credential stops working.

## Run the edge

On a small host at the branch, run the `mdm` image with an env file (never put the token on a command line):

```sh
# edge.env
MDM_ROLE=edge
MDM_SERVER_URL=https://mdm.example
MDM_CA_SHA256=<the root CA hash, as for the agents>
MDM_EDGE_TOKEN=<join token>
MDM_EDGE_CACHE_GB=50
```

```sh
podman run -d --name mydm-edge --env-file edge.env -p 8081:8081 \
  -v mydm-edge:/var/lib/mdm/edge ghcr.io/yplo/mydm:latest
```

At its first start the edge makes a key, sends a certificate request with the token and gets an edge certificate (or a bearer credential where the server has no edge CA yet). It then signs in with it, renews it at 70 % of its life, and checks the server for its site's files every 10 minutes (`MDM_EDGE_SYNC_SECS`). The token is only read at the first start; remove it from the env file afterwards. All edge variables are in [AGENTS.md §5](../AGENTS.md#5-build-run-and-test) and [server/README.md](../server/README.md).

### Moving off the old edge

Before the edge cache, an edge was started with `MDM_ROLE=edge` and the **central database URL** (`MDM_DATABASE_URL`) instead of `MDM_SERVER_URL`. Releases up to 26.12.22 still ran it with a warning; later releases don't have it. An edge host started that way on a newer image stops at once and its log says `MDM_ROLE=edge needs MDM_SERVER_URL`. The new edge serves files only, so devices that were enrolled with the old edge's address as their server need that name to lead to the central server before you switch the old edge off.

To move it: add the site and an edge here, then start the host again with the env file above (`MDM_SERVER_URL` and a join token, no `MDM_DATABASE_URL`).

A host that still runs an older image keeps noting itself in the audit log (`edge.legacy_running`, daily). Until a week after its last entry, **Settings → MyDM updates → After the upgrade** lists **Edges on the central database** with the host names.

## Watching and revoking edges

Each edge shows its **State** (**Waiting to join**, **Active**, **Unreachable**, **Server unreachable**, **Revoked**), when it was **Last seen**, how full its **Cache** is, and **Device reports (24 h)**: **Files that didn't match** and **Errors**.

- Devices report an edge that serves a file whose hash doesn't match. When enough different devices do within 24 hours (**Settings → Content → Revoke an edge after bad files from**, default 3), the edge is revoked at once and the site's `Edges:` policy drops it within a minute. One faulty device can't take an edge out.
- Unreachable and HTTP errors never revoke an edge; revoke by hand with **Revoke** if needed.
- **Delete site** releases its groups and revokes its edges.

Every change is in the audit log.

## From the command line

`mydmctl sites list|create|groups|rename|delete|edges|add-edge|join-token|revoke-edge` does the same as the page ([ADMIN-CLI.md](ADMIN-CLI.md)); `add-edge` prints the join token once.

## Older agents

An agent that doesn't know **Content sources** reports it `unsupported`, which counts as compliant, and keeps downloading from the server. The Windows, Linux and Android agents use the edges; FreeBSD agents download from the server.
