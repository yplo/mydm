#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Cleans the published images on ghcr.io and Docker Hub: takes GitHub's push event out of the
provenance of the tags to keep, and deletes the tags named for deletion.

Run by .github/workflows/registry-cleanup.yml, never by the release pipeline.

  strip   KEEP tags: an attestation that holds `github_event_payload` (it names the pusher's email
          address) is taken out of the image index; the image itself and its SBOM stay as they are.
          The changed tags need a new signature (sign-images.yml).
  delete  DELETE tags and the signatures of digests that are gone. On ghcr.io also untagged
          versions, but only those no tag leads to: the parts of a kept image are untagged too.

Nothing is written without --apply. Credentials come from the environment: GHCR_USER, GHCR_TOKEN,
HUB_USER, HUB_TOKEN (without them only public reads work).
"""
import argparse
import base64
import datetime
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

MARK = b"github_event_payload"
INDEX = ("application/vnd.oci.image.index.v1+json",
         "application/vnd.docker.distribution.manifest.list.v2+json")
ACCEPT = ", ".join(INDEX + ("application/vnd.oci.image.manifest.v1+json",
                            "application/vnd.docker.distribution.manifest.v2+json"))


def sha(body):
    return "sha256:" + hashlib.sha256(body).hexdigest()


def dump(value):
    return json.dumps(value, separators=(",", ":")).encode()


def request(method, url, headers=None, body=None):
    headers = dict(headers or {})
    auth = headers.pop("Authorization", None)
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    if auth:
        # Blobs redirect to a storage host, which must not get the registry's credential.
        req.add_unredirected_header("Authorization", auth)
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.status, r.headers, r.read()


class Registry:
    """One repository in one registry, over the OCI distribution API."""

    def __init__(self, name, base, auth, repo, user=None, secret=None):
        self.name, self.base, self.auth, self.repo = name, base, auth, repo
        self.user, self.secret, self.tokens = user, secret, {}

    def token(self, actions):
        head = {}
        if self.user and self.secret:
            pair = base64.b64encode(f"{self.user}:{self.secret}".encode()).decode()
            head["Authorization"] = "Basic " + pair
        url = f"{self.auth}&scope=repository:{self.repo}:{actions}"
        answer = json.loads(request("GET", url, head)[2])
        return answer.get("token") or answer["access_token"]

    def call(self, method, path, body=None, kind=None, actions="pull"):
        url = path if path.startswith("http") else f"{self.base}/v2/{self.repo}/{path}"
        for attempt in (0, 1):
            head = {"Accept": ACCEPT}
            if kind:
                head["Content-Type"] = kind
            if self.auth:
                if actions not in self.tokens:
                    self.tokens[actions] = self.token(actions)
                head["Authorization"] = "Bearer " + self.tokens[actions]
            try:
                return request(method, url, head, body)
            except urllib.error.HTTPError as e:
                # Docker Hub's tokens last five minutes.
                if e.code != 401 or attempt:
                    raise
                self.tokens.pop(actions, None)

    def manifest(self, ref):
        """The exact bytes and media type, or None when there is no such manifest."""
        try:
            _, head, body = self.call("GET", f"manifests/{ref}")
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            raise
        return body, head.get("Content-Type", "").split(";")[0]

    def blob(self, digest):
        body = self.call("GET", f"blobs/{digest}")[2]
        if sha(body) != digest:
            raise ValueError(f"{self.name}: blob {digest} has other content")
        return body

    def put_blob(self, body):
        _, head, _ = self.call("POST", "blobs/uploads/", b"", actions="pull,push")
        where = urllib.parse.urljoin(f"{self.base}/v2/{self.repo}/", head["Location"])
        where += ("&" if "?" in where else "?") + "digest=" + sha(body)
        self.call("PUT", where, body, "application/octet-stream", "pull,push")

    def put_manifest(self, ref, body, kind):
        self.call("PUT", f"manifests/{ref}", body, kind, "pull,push")

    def tags(self):
        out, last = [], ""
        while True:
            page = json.loads(self.call("GET", f"tags/list?n=100&last={last}")[2]).get("tags") or []
            page = [t for t in page if t not in out]
            if not page:
                return out
            out, last = out + page, page[-1]


def strip(reg, tag, apply):
    """Takes marked provenance out of `tag`. Returns (old digest, new digest), None if no such tag."""
    got = reg.manifest(tag)
    if got is None:
        return None
    body, kind = got
    old, index = sha(body), json.loads(body)
    if "manifests" not in index:
        return old, old
    kept, uploads = [], []
    for entry in index["manifests"]:
        if entry.get("annotations", {}).get("vnd.docker.reference.type") != "attestation-manifest":
            kept.append(entry)
            continue
        raw, part_kind = reg.manifest(entry["digest"])
        part = json.loads(raw)
        stay = [i for i, l in enumerate(part["layers"]) if MARK not in reg.blob(l["digest"])]
        if len(stay) == len(part["layers"]):
            kept.append(entry)
            continue
        if not stay:
            continue
        # Newer builders use OCI's shared empty config ({}), older ones list the layers in it.
        config, config_body = json.loads(reg.blob(part["config"]["digest"])), None
        if "rootfs" in config:
            ids = config["rootfs"]["diff_ids"]
            if len(ids) != len(part["layers"]):
                raise ValueError(f"{reg.name}:{tag}: attestation config does not match its layers")
            config["rootfs"]["diff_ids"] = [ids[i] for i in stay]
            config_body = dump(config)
            part["config"] = {**part["config"], "digest": sha(config_body),
                              "size": len(config_body)}
        part["layers"] = [part["layers"][i] for i in stay]
        part_body = dump(part)
        uploads.append((config_body, part_body, part_kind))
        kept.append({**entry, "digest": sha(part_body), "size": len(part_body)})
    if kept == index["manifests"]:
        return old, old
    index["manifests"] = kept
    new_body = dump(index)
    if apply:
        for config_body, part_body, part_kind in uploads:
            if config_body is not None:
                reg.put_blob(config_body)
            reg.put_manifest(sha(part_body), part_body, part_kind)
        reg.put_manifest(tag, new_body, kind)
        if sha(reg.manifest(tag)[0]) != sha(new_body):
            raise ValueError(f"{reg.name}:{tag} does not read back as written")
    return old, sha(new_body)


def reachable(reg, refs):
    """Every digest a tag or digest in `refs` leads to."""
    seen = set()
    for ref in refs:
        got = reg.manifest(ref)
        if got is None:
            raise ValueError(f"{reg.name}:{ref} is listed but can't be read")
        seen.add(sha(got[0]))
        seen.update(m["digest"] for m in json.loads(got[0]).get("manifests", []))
    return seen


def orphans(reg, gone, extra, keep):
    """Digests only deleted tags lead to, and those of `extra`. Docker Hub keeps serving a manifest
    by digest after its tag is gone or moved, so these are deleted as well."""
    out = []
    for ref in gone + extra:
        got = reg.manifest(ref)
        if got is None:
            continue
        for digest in [sha(got[0])] + [m["digest"] for m in json.loads(got[0]).get("manifests", [])]:
            if digest not in keep and digest not in out:
                out.append(digest)
    return out


def signed_digest(tag):
    m = re.fullmatch(r"sha256-([0-9a-f]{64})(\.sig|\.att|\.sbom)?", tag)
    return "sha256:" + m.group(1) if m else None


def plan_delete(reg, tags, delete, protect):
    """(tags to delete, digests that must stay). Signatures go with the image they sign."""
    real = [t for t in tags if not signed_digest(t)]
    stay = [t for t in real if t not in delete]
    if not stay:
        raise ValueError(f"{reg.name}: this would delete every tag")
    keep = reachable(reg, stay + [d for d in protect if reg.manifest(d)])
    gone = [t for t in real if t in delete]
    gone += [t for t in tags if signed_digest(t) and signed_digest(t) not in keep]
    keep |= reachable(reg, [t for t in tags if signed_digest(t) and t not in gone])
    return gone, keep


class Ghcr:
    """GitHub's package versions: the only way to delete on ghcr.io."""

    def __init__(self, owner, package, token):
        self.url = f"https://api.github.com/users/{owner}/packages/container/{package}/versions"
        self.head = {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json"}

    def versions(self):
        out, page = [], 1
        while True:
            got = json.loads(request("GET", f"{self.url}?per_page=100&page={page}", self.head)[2])
            out += got
            if len(got) < 100:
                return out
            page += 1

    def delete(self, version):
        request("DELETE", f"{self.url}/{version}", self.head)


def versions_to_delete(versions, gone, keep, now):
    """Versions whose tags all go, and untagged ones nothing leads to. A version younger than an
    hour is left alone: a build may have pushed its parts but not its tag yet."""
    out = []
    for v in versions:
        tags = v["metadata"]["container"]["tags"]
        age = now - datetime.datetime.fromisoformat(v["created_at"].replace("Z", "+00:00"))
        if v["name"] in keep or age < datetime.timedelta(hours=1):
            continue
        if all(t in gone for t in tags):
            out.append(v)
    return out


def hub_login(user, secret):
    body = dump({"identifier": user, "secret": secret})
    answer = request("POST", "https://hub.docker.com/v2/auth/token",
                     {"Content-Type": "application/json"}, body)[2]
    return {"Authorization": "Bearer " + json.loads(answer)["access_token"]}


def registries(owner, package, hub_owner):
    env = os.environ.get
    repo = f"{owner}/{package}"
    out = [Registry("ghcr", "https://ghcr.io", "https://ghcr.io/token?service=ghcr.io", repo,
                    env("GHCR_USER"), env("GHCR_TOKEN"))]
    if hub_owner:
        out.append(Registry("hub", "https://registry-1.docker.io",
                            "https://auth.docker.io/token?service=registry.docker.io",
                            f"{hub_owner}/{package}", env("HUB_USER"), env("HUB_TOKEN")))
    return out


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("command", choices=["strip", "delete"])
    p.add_argument("--owner", required=True)
    p.add_argument("--hub-owner", default="")
    p.add_argument("--package", default="mydm")
    p.add_argument("--tags", required=True, help="the tags to strip or to delete, space-separated")
    p.add_argument("--protect", default="", help="digests that must stay, space-separated")
    p.add_argument("--digests", default="",
                   help="delete: digests a strip replaced, space-separated")
    p.add_argument("--apply", action="store_true")
    a = p.parse_args()
    names, protect = a.tags.split(), a.protect.split()
    did = "" if a.apply else "would be "
    for reg in registries(a.owner, a.package, a.hub_owner):
        if a.command == "strip":
            for tag in names:
                got = strip(reg, tag, a.apply)
                if got is None:
                    print(f"{reg.name}:{tag}: no such tag")
                elif got[0] == got[1]:
                    print(f"{reg.name}:{tag}: clean, {got[0]}")
                else:
                    print(f"{reg.name}:{tag}: {did}changed, {got[0]} -> {got[1]}")
            continue
        gone, keep = plan_delete(reg, reg.tags(), names, protect)
        for tag in gone:
            print(f"{reg.name}:{tag}: {did}deleted")
        if reg.name == "hub":
            left = orphans(reg, gone, a.digests.split(), keep)
            for digest in left:
                print(f"hub {digest}: {did}deleted")
            if a.apply:
                head = hub_login(reg.user, reg.secret)
                for tag in gone:
                    request("DELETE", "https://hub.docker.com/v2/repositories/"
                            f"{reg.repo}/tags/{urllib.parse.quote(tag)}/", head)
                for digest in left:
                    try:
                        reg.call("DELETE", f"manifests/{digest}", actions="pull,push,delete")
                    except urllib.error.HTTPError as e:
                        if e.code != 404:
                            print(f"::warning::hub {digest} could not be deleted: HTTP {e.code}")
        elif reg.secret:
            api = Ghcr(a.owner, a.package, reg.secret)
            now = datetime.datetime.now(datetime.timezone.utc)
            for v in versions_to_delete(api.versions(), gone, keep, now):
                tags = " ".join(v["metadata"]["container"]["tags"]) or "untagged"
                print(f"ghcr {v['name']} ({tags}): {did}deleted")
                if a.apply:
                    api.delete(v["id"])
        if a.apply:
            # What stays must still be whole.
            reachable(reg, [t for t in reg.tags() if t not in gone])
            print(f"{reg.name}: the remaining tags can be read")
    return 0


if __name__ == "__main__":
    sys.exit(main())
