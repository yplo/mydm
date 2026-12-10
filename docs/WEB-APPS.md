# Web apps

A web app is a web site that devices install like an app: its own name, icon and window, an entry in the Start menu or the app grid, and on Windows an entry in **Installed apps**, from where it is removed the normal way. You keep a catalogue of web apps in the console, then add a **Web app** setting to a policy for each one a group should get. Design: [web apps as installable apps](design/web-apps-as-installable-apps.md); contract §28.

<!-- toc:begin -->
**Contents**

- [The catalogue](#the-catalogue)
- [Adding a web app](#adding-a-web-app)
- [Icons](#icons)
  - [When devices get a new icon](#when-devices-get-a-new-icon)
- [Putting a web app on devices](#putting-a-web-app-on-devices)
- [What devices do](#what-devices-do)
- [Plain http sites](#plain-http-sites)
<!-- toc:end -->

## The catalogue

Open **Apps → Web apps**. It lists every web app with its icon, name, start address, category and version; search with **Search web apps**. Changes to its name, address or colours reach devices with the next version of each policy that uses it; a new icon usually gets there by itself ([below](#when-devices-get-a-new-icon)).

![The Web apps page](images/console-web-apps.png)

## Adding a web app

Choose **Add web app** and fill in:

| Field | Meaning |
| --- | --- |
| Name | Shown in the Start menu, the app grid and Installed apps |
| Short name | Under the icon; at most 30 characters. Empty: the name |
| Start address | `https://` only, unless the host is listed under [plain http sites](#plain-http-sites) |
| Scope | Addresses under this prefix stay in the app window; others open in the browser. Empty: the start address's folder |
| Window | **Its own window**, **Own window with back and reload buttons**, or **Normal browser window** |
| Description, Publisher, Category | Shown in the store and in Installed apps |
| Theme color, Background color | The window's colours and the drawn icon |

## Icons

When you add a web app, MyDM looks for the site's own icon: the icons of its web manifest, its `apple-touch-icon` and its favicon, and takes the best one. This takes a few seconds; until then, and when the site has none, the web app has an icon MyDM draws in the theme color. The web app's page says where its icon comes from.

- **Upload icon** (later **Replace icon**) takes your own: a square PNG of at least 512 pixels or an SVG. An uploaded icon always wins; MyDM never replaces it by itself, also not when you change the start address.
- **Find icon on the site** looks again, for example after the site got a new logo. If you uploaded an icon, the console asks before replacing it.

MyDM makes every size the devices need from the icon and stores them in the content store. Devices use that copy on every platform and never fetch the icon from the site.

**Which sites are looked at.** The staging service does this, because it is the only part of MyDM that calls the internet. It reads only `https://` sites with a public address. Internal sites, plain `http://` sites, sites that show their icon only after sign-in, and servers without internet access need an upload. To turn the automatic lookup off, use **Settings → Web apps → Find icons on the sites** (`web_apps.detect_icons`).

A lookup (`web_app_icon_lookups.status`; staging's `claim_lookup`, `lookup_found` and `lookup_failed`, then `mdm-api`'s `apply_found`) goes like this:

```mermaid
stateDiagram-v2
    [*] --> queued: web app added, address changed, Find icon, or the upgrade
    queued --> fetching: staging takes it
    fetching --> found: site answered with an icon
    fetching --> queued: site did not answer, up to 3 tries
    fetching --> failed: no icon, or no answer after 3 tries
    found --> applied: every size made and saved
    found --> failed: no usable picture
    applied --> queued: Find icon again
    failed --> queued: Find icon again
    applied --> [*]
```

### When devices get a new icon

MyDM publishes a new version of the policies that use the web app, with only the icon changed, and moves the groups that have the policy to it. Devices show the new icon after their next sync. It does this only when the person who added or replaced the icon may publish policies for every group. It leaves a policy alone when a group uses an older version of it or when it has an unpublished draft; that policy takes the icon the next time you publish it.

## Putting a web app on devices

On **Policies**, open a policy, add the setting **Web app** (`desktop.web_app@1` for Windows and Linux; `android.web_app@1` for Android) and pick the web app from the catalogue. One setting per web app. Choose:

- **Install**: **Required** (installed on every device and put back if removed) or **Available** (offered in the App Store for people to install and remove themselves; on Windows and Linux agents don't offer web apps in the store yet, so use Required there).
- **Browser** (Windows and Linux): **Best one installed** (Windows: Edge, Chrome, Chromium; Linux: Chromium, Chrome, Edge, Firefox), or a particular one. Firefox has no app window and opens a normal browser window.

Publishing fills the web app's name, addresses and icons into the setting from the catalogue. Removing the setting from the policy removes the app from the devices.

## What devices do

- **Windows:** a Start menu shortcut with the web app's icon that opens the site in an app window of the chosen browser, and an **Installed apps** entry with the app's icon and publisher.
- **Linux:** a `.desktop` file and icons in the system's application folders; it shows in the app grid.
- **Android:** a home screen shortcut with the web app's icon. Android lets an app only ask for a shortcut, so for a required web app the person gets a notification (at most once a day), taps it and confirms; until then the setting is **pending** (`shortcut_not_accepted`). The agent's App Store lists every web app too, with **Add to home screen** and **Open**. A new icon or name reaches the shortcut without asking again. The site opens in a tab of the default browser, or in MyDM's own web view when the browser can't do that or the setting's **Container** says so; the web view keeps to the web app's scope and hands other links to the browser. When you remove the setting, the shortcut turns grey and says the web app is no longer provided, because Android doesn't let an app take shortcuts off the home screen. In kiosk mode there is no home screen, so a required web app is reported `unsupported`, which counts as compliant. Agents from before this release report the setting `unsupported`.

  <img src="images/android-web-app-notification.png" alt="The notification that asks for a required web app" width="240"> <img src="images/android-web-app-home.png" alt="The web app on the home screen with the icon of its site" width="240">

Devices need to reach the site itself; MyDM only installs the app.

## Plain http sites

A web app must start at an `https://` address. For internal sites without TLS, list their host names under **Settings → Web apps → Hosts allowed over plain http** (e.g. `wiki.corp.lan`).
