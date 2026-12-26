# App families

`known.json` (`app_families_format` 1) says which packages of different feeds are the same app, so the catalog shows Firefox from winget, Debian and F-Droid as one entry (`docs/design/app-lifecycle-and-internal-app-store.md`, "One app, several platforms"). `mdm-api` embeds it (`app_family.rs`) and adds the apps of `schema/app-templates`, so an app that is in a template needs an entry here only for packages the template doesn't name.

Add an app when its packages have different names. Packages with the same name are matched without an entry, but only as "same name only", which an admin has to confirm. A package belongs to one app; the test `known_apps_are_listed_once` checks it.

The IDs were checked against the package lists of the preset feeds on 7 Dec 2026. Those that are in none of these lists (Google Play IDs and packages of vendors' own repositories, such as `brave-browser`, `signal-desktop`, `tailscale` and `mullvad-vpn`) were written from general knowledge and not checked. A wrong ID matches nothing.

`helm` and `oci` name the app's official charts and images, by their whole address: the chart repository without `https://` and the chart (`charts.gitlab.io/gitlab-runner`), or the registry and the repository in full and without a tag (`docker.io/library/nginx`). Only these join the app; any other copy stays an entry of its own (`docs/design/helm-and-container-updates.md`, "One app, every form"). So add an address only when the app's own publisher documents it, never a repackaged image or a mirror. A server and its desktop client are two apps (`nextcloud-server`). That these charts and images exist was checked on 20 Dec 2026; that they are the publishers' own was written from general knowledge.
