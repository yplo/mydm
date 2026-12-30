# android/app: the Android agent app

The app that becomes device owner (Java, Material Design 3). Flavours: `offline` (default, no Google library; CI checks it) and `gms`. `backend/` holds `PolicyBackend` and `DpcBackend`, which applies settings through `DevicePolicyManager` and undoes what a later policy drops, plus the managers for apps, Wi-Fi and certificates, kiosk, branding, app control and sign-in; `sync/` the sync job, inventory and reset-token escrow; `push/` the MQTT foreground service; `provisioning/` QR and `adb` enrollment; `ui/` the status, store, unlock, kiosk and sign-in screens. Text comes only from string resources in every shipped language.

<!-- toc:begin -->
**Contents**

- [Build and test](#build-and-test)
- [See also](#see-also)
- [Modules](#modules)
<!-- toc:end -->

## Build and test

```sh
cd android
JAVA_HOME=<JDK 17> ./gradlew :app:testOfflineDebugUnitTest :app:assembleOfflineDebug :app:checkOfflineHasNoGoogle :app:checkApkAbis
```

Emulator runs: `android/scripts/` (`fresh-emulator-e2e.sh`, `store-emulator-test.sh`, `screenshots.sh`). Always pass the emulator serial to `adb`.

## See also

[`android/README.md`](../../android/README.md); [`docs/ANDROID-ENROLLMENT.md`](../../docs/ANDROID-ENROLLMENT.md), [`docs/ANDROID-MANAGEMENT.md`](../../docs/ANDROID-MANAGEMENT.md).

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `AdminReceiver.java` | Device/profile owner receiver. |
| `AgentApp.java` | Process entry: notification channel and the periodic sync job. |
| `AgentStore.java` | Agent state on the device. |
| `backend/AppControlManager.java` | `android.app_control@1` on a device-owner phone (PLAN.md, "Application allow and block lists (app control)"). |
| `backend/AppControlRequestReceiver.java` | Request approval from a blocked app's notification (not exported: only the agent's own notification can send it). |
| `backend/AppInstaller.java` | `android.applications@1` in offline mode (PLAN.md "App lifecycle"): installs from the content store by SHA-256, silently as device owner. |
| `backend/AppProvenance.java` | Reads what `Provenance` compares: who started each install, the signing certificate, and the permissions and roles each app holds. |
| `backend/BrandingManager.java` | `android.branding@1`: the organization's home and lock screen wallpaper (PLAN.md, "Branding images"). |
| `backend/ChromeBookmarks.java` | Puts the person's synced bookmarks into Chrome as its read-only managed bookmarks (docs/design/user-settings-sync.md, "Bookmarks on Android"), through Chrome's managed configuration key `ManagedBookmarks` (a JSON string), set by the agent … |
| `backend/ComplianceManager.java` | `android.compliance_profile@1` (docs/contracts/v1.md §55): tests the phone against the profile after the other settings of a round, and in enforce mode adds the fixes of failing rules to the settings, so they are applied, kept and undone … |
| `backend/CompliancePhone.java` | The facts of compliance checks as Android tells them (`ComplianceFacts`, contract §55.2). |
| `backend/ContactLossGuard.java` | Notice and lock after a long time without contact (`mdm.contact_loss@1`, contract §57; counting in core `ContactLoss`). |
| `backend/DownloadGate.java` | Roaming, metered networks and the user's pause on Android (`mdm.download_rules@1`; docs/contracts/v1.md §45). |
| `backend/DpcBackend.java` | Offline mode: the agent is device owner (or profile owner) and applies AMAPI-shaped settings with DevicePolicyManager (PLAN.md, "Google Android Management API (AMAPI) compatibility"). |
| `backend/HomeScreens.java` | The agent's home apps: lost mode, the sign-in screen and the two kiosk screens. |
| `backend/InstallPromptReceiver.java` | The install prompt's <b>now</b> button in the notification and the alarm for its next step (`mdm.install_prompts@1`, contract §56). |
| `backend/InstallResultReceiver.java` | Result of a silent install or uninstall. |
| `backend/InstallSource.java` | Where an installed app came from (docs/design/app-provenance-tracing.md, "Step 1"): this agent, Google Play or something else, as Android recorded it, and the catalog app a held setting names for what this agent installed. |
| `backend/InstallSourceWindow.java` | Lets the person confirm the agent's own installs in a work profile (docs/design/android-management-modes.md, "Apps in the work profile"). |
| `backend/KioskHomeGuard.java` | The agent's side of the kiosk home screen (docs/design/android-kiosk-launcher3.md): writes the configuration the Launcher3 fork reads, switches the fork's activity on and off, and falls back to the basic grid (`KioskActivity`) after … |
| `backend/KioskLookManager.java` | `android.kiosk_home@1`: wallpaper, grid, icon size and install bar of the multi-app kiosk's home screen (docs/design/android-kiosk-launcher3.md, "Build spec: kiosk home screen options"). |
| `backend/KioskManager.java` | `android.kiosk@1` in offline mode (PLAN.md, "Android kiosk mode and QR provisioning"). |
| `backend/LockdownVpnAccess.java` | `mdm.server_access@1` on Android (docs/design/server-access-policy.md): Android has no firewall a device owner controls, so the one thing that can cut the agent off from MyDM is an always-on VPN in lockdown mode. |
| `backend/LostModeManager.java` | Lost mode on the phone (docs/contracts/v1.md §42.2). |
| `backend/NetworkSettings.java` | `android.wifi@1` (ONC NetworkConfiguration, as in AMAPI openNetworkConfiguration) and `android.ca_certificate@1` in offline mode. |
| `backend/OfflineCodes.java` | Offline codes on Android without the date and time (docs/contracts/v1.md §27): the kiosk pause and the lockout after wrong codes are counted on the time since boot (`OfflineTimer`), which a wrong or corrected clock never moves. |
| `backend/PauseReminderReceiver.java` | The alarm an hour before the person's download pause ends (`mdm.download_rules@1`, contract §45): shows the reminder when `net.yplo.mydm.core.DownloadRules#reminderDue` says so, otherwise sets the alarm again (the clock moved, or the pause … |
| `backend/PlanGate.java` | Install plans on Android (`mdm.install_plan@1`, docs/contracts/v1.md §38): before the first new APK version of a round is installed, the agent asks the server once about every app the policy names that needs installing (installed version … |
| `backend/PlayApps.java` | `android.play_app@1` in offline mode (PLAN.md, "App catalog import from Google Play and F-Droid"): an app the device gets from the Google Play Store, never from the MDM. |
| `backend/PolicyBackend.java` | Where settings and commands are carried out (PLAN.md, "One app, two backends"). |
| `backend/PolicyImages.java` | Pictures a setting names by SHA-256 (`android.branding@1`, `android.kiosk_home@1`): fetched from the content store, checked against the hash and kept in a folder of the app's files, so they are there with the server unreachable. |
| `backend/PromptGate.java` | Asking the person before an update closes an app or the phone restarts (`mdm.install_prompts@1`, docs/contracts/v1.md §56; the rules are in `InstallPrompts`). |
| `backend/RemovalManager.java` | Removal requests on Android (`mdm.removal_request@1`; docs/design/removal-requests.md): sends and takes back the person's request, keeps the server's answer for the status screen, and holds an approved unenroll until its notice has run out. |
| `backend/SigninManager.java` | `android.user_signin@1` in offline mode (PLAN.md, "User sign-in on enrolled devices and kiosk hardening"). |
| `backend/StorageJob.java` | The agent's storage job on Android, `mdm.agent_storage@1` (docs/design/storage-limits-and-logging-controls.md, "Agent storage job", "Android"). <p>Runs at the end of a round, at most once an hour. |
| `backend/StoreAppDetails.java` | The descriptions of the App Store's apps (`AppDetails`), asked for when the store opens and kept in the app's files, so the store reads the same offline. |
| `backend/StoreAppIcons.java` | Icons of the apps the App Store offers (`mdm.icon` of `android.applications@1`, contract §25), for apps that aren't installed yet: fetched from the content store by SHA-256 and kept in the app's files under that name, so the store shows … |
| `backend/StoreHistory.java` | Keeps the app store's history (`InstallHistory`) of the apps the policies name: `android.applications@1` and `android.play_app@1`. |
| `backend/StoreIconOverrides.java` | The admin's own icon pictures and icon package (owner, 5 Dec 2026; `mdm.agent_ui@1 store_icon_overrides` and `store_icon_pack`): each is downloaded by its SHA-256 from the content store during the sync (checked by `HttpClient#download`) … |
| `backend/TimeSettings.java` | `android.time@1` (docs/design/certificates-and-wpa-enterprise-802-1x-radius.md, "Build spec"): automatic date and time, and a fixed time zone. |
| `backend/UpdateGate.java` | Business hours and activity holds on Android (`mdm.update_schedule@1`; docs/design/business-hours-and-activity-aware-updates.md). |
| `backend/UsbControl.java` | `android.usb@1` on the phone (docs/design/usb-device-control.md, "Build spec: USB on Android"): USB data signaling, which only the agent turns back on when it turned it off, and the inventory section `usb` while the setting's `monitor` is … |
| `backend/WebAppShortcuts.java` | `android.web_app@1` in offline mode (contract §28.4): a home screen shortcut with the web app's own icon that opens `WebAppActivity`. |
| `backend/WifiCertificate.java` | The phone's network certificate for company Wi-Fi with EAP-TLS (docs/contracts/v1.md §54). |
| `backend/WorkAppsPause.java` | Pausing work apps while a device is not compliant: the `pause_work_apps` command (docs/design/compliance-configuration.md, "How actions are built"; contract command@1). |
| `backend/WorkProfileManager.java` | `android.work_profile@1` (docs/design/android-management-modes.md, "Build spec: work profiles"; contract §31): copy and paste and sharing between the work profile and the personal side, work contacts on the personal side, the names Android … |
| `location/LocationReceiver.java` | The location alarm, movement fixes, network changes and shutdown (contract §42.1). |
| `location/LocationReporter.java` | Location reports on the phone (docs/contracts/v1.md §42): on a schedule (an alarm), after movement (platform location updates with a minimum distance), after a network change, at shutdown, when the battery is nearly empty, after boot, … |
| `net/DeviceIdentity.java` | The device identity key and certificate (ARCHITECTURE.md §7.2, §8.3: "device identity key ... in Android Keystore (hardware-backed where available)"). |
| `net/DeviceRoute.java` | Connections to a device address that has no DNS record (`DeviceAddress`): they go to the console's name, while the TLS server name, the certificate check and the `Host` header keep the device's name. |
| `net/HttpClient.java` | HTTPS to the MDM server. |
| `provisioning/AdbEnrollActivity.java` | Lab enrollment after `adb shell dpm set-device-owner`: <pre>adb shell am start -n net.yplo.mydm.agent/.provisioning.AdbEnrollActivity \ --es server_url http://10.0.2.2:8081 --es enroll_token mdmenr_… [--es ca_sha256 …]</pre> The manifest … |
| `provisioning/EnrollSignin.java` | Signing in before a personal phone enrolls (docs/design/android-work-profile-follow-ups.md, part 5; contract §34). |
| `provisioning/Enrollment.java` | Token enrollment (ARCHITECTURE.md §7): POST /device/v1/enroll with the token from the QR admin extras (or adb in the lab), check the returned key manifest against the returned trust roots before keeping anything, store the credential and … |
| `provisioning/GetProvisioningModeActivity.java` | Android 10+ provisioning asks the DPC which mode to set up. |
| `provisioning/PolicyComplianceActivity.java` | Last provisioning step on Android 10+: switch a new work profile on, start enrollment with the admin extras, then let setup finish. |
| `provisioning/WorkProfileNotices.java` | Work profile notices (docs/design/android-work-profile-follow-ups.md, parts 1 and 3). <p>Personal side: at BYOD setup this copy makes the profile notice key and puts it in the admin extras (`#prepare`); afterwards `#check` (a job every few … |
| `provisioning/WorkProfileSetup.java` | Work profiles on personal phones (docs/design/android-management-modes.md, "Build spec: work profiles"): whether this copy of the app may start Android's work profile setup, the request that starts it, and the steps the copy inside the new … |
| `push/MqttLite.java` | The few MQTT 3.1.1 packets the agent needs (PLAN.md, "Messaging and push (MQTT)"): CONNECT, SUBSCRIBE, PUBLISH in (QoS 0/1, acknowledged), PUBLISH out (acks), PINGREQ. |
| `push/PushService.java` | Keeps the MQTT connection in a foreground service (PLAN.md: "the agent keeps the MQTT connection in a foreground service with a 5–15 minute keep-alive"). |
| `sync/AppIconFiles.java` | Icons of the installed apps for the console's app lists (docs/contracts/v1.md §62): the launcher icon as Android draws it, worked out once per app version. |
| `sync/BootReceiver.java` | After boot or an agent update: lost mode back on screen, the periodic job, location alarm and download pause reminder re-armed, one check-in. |
| `sync/BreakglassVault.java` | Break-glass codes in the credential vault (docs/contracts/v1.md §27.3), one per action the held `mdm.offline_codes@1` lists, as accounts `breakglass:<action>`. |
| `sync/ClockGuard.java` | Wrong clocks on Android (docs/contracts/v1.md §33; rules in `SignedTime`): before each round the clock is checked against the build date and the last-known-good time (the last verified signed time, moved on by the time since boot); while … |
| `sync/ContactLossJob.java` | Looks every few hours how long the server hasn't answered (`ContactLossGuard`). |
| `sync/Inventory.java` | Inventory for Android (PLAN.md, "Device inventory and change history"): hardware, OS, apps, security posture, network and MDM facts. |
| `sync/NoticeJobService.java` | The personal side's periodic look at its work profile (docs/design/android-work-profile-follow-ups.md, part 1): Android sends profile broadcasts only to apps that run, so this job checks quiet mode and the profile's presence every few … |
| `sync/ResetTokenVault.java` | The Android passcode reset token in the credential vault (PLAN.md, "Credential vault": "the passcode reset token follows the same versioning"; docs/contracts/v1.md §13). |
| `sync/ServerRoots.java` | Follows the server's root CA when it is replaced (docs/contracts/v1.md §50): the pins of a verified list are added at once, and the others dropped only after the server was reached with the listed ones alone, so a mistake on the server … |
| `sync/SyncJobService.java` | HTTPS polling as a scheduled job (PLAN.md, "HTTPS fallback polling"). |
| `sync/SyncNowReceiver.java` | "Sync now" from the shell, for lab scripts: `adb shell am broadcast -n net.yplo.mydm.agent/.sync.SyncNowReceiver`. |
| `ui/AgentActivity.java` | Base of the agent's screens: Material 3 (AppCompat, which Material Components need), dynamic colour from the wallpaper on Android 12+ where the device offers it (the brand colours otherwise), and the top app bar wired up. |
| `ui/CheckLine.java` | How the check for changes goes that the person asked for (`SyncRound`): a ring and a line that TalkBack reads out. |
| `ui/IconPacks.java` | The built-in icon sets, shipped as packages in the APK's assets (`icon-packs/<set>.mdmicons`, copied from `ui/assets/icon-packs` by the build; owner, 5 Dec 2026), read once per set and decoded per icon with a small memory cache. |
| `ui/InstallConfirmActivity.java` | Shows Android's question whether to install an app in the work profile, opened by the agent's notification. |
| `ui/InstallFailures.java` | Why an app didn't install, as the store, its history and the notifications say it. |
| `ui/InstallNotifications.java` | App installs as a notification with a progress bar (PLAN.md, "Progress and notifications on devices"): downloading with sizes from Android's own `Formatter`, then checking and installing with an indeterminate bar, and a short result for … |
| `ui/InstallPromptActivity.java` | Which app updates wait and whether the phone restarts, with <b>now</b>, <b>Later</b> and the deadline (`mdm.install_prompts@1`, contract §56). |
| `ui/KioskActivity.java` | Kiosk home screen of single-app kiosks, and the basic grid of multi-app kiosks whose Launcher3 home screen kept crashing (docs/design/android-kiosk-launcher3.md, "Fallback to the basic grid"). |
| `ui/KioskInstallBar.java` | The bar at the bottom of the kiosk home screen that says an app is being installed or updated (docs/design/android-kiosk-launcher3.md, "Build spec: kiosk home screen options"). |
| `ui/KioskTopBar.java` | The title bar of the kiosk home screen (docs/design/android-kiosk-launcher3.md, "Top bar"), shown by the Launcher3 fork in place of its search bar (`res/layout/search_container_workspace.xml`). |
| `ui/Labels.java` | Plain-language names for setting types and states, the same words as the Windows and Linux tray (mdm_core::local::setting_title, mdm-ui-core text.rs), in the agent's language (res/values*). |
| `ui/Lang.java` | The agent's language (PLAN.md, "Languages and translations"): the system language unless the user picks another under Language on the status screen. |
| `ui/LostModeActivity.java` | The lost-mode screen (docs/contracts/v1.md §42.2): the message from IT, the phone number with a call button, and nothing else. |
| `ui/Notifications.java` | Native notifications for admin messages (PLAN.md, "Progress and notifications on devices") and the agent's own reminders. |
| `ui/PasswordChange.java` | Changing the person's own passwords from the status screen (docs/contracts/v1.md §19, 5 Dec 2026): the screen lock goes to Android's own screen (`#screenLock`), and the MyDM password of the person who signed in with `android.user_signin@1` … |
| `ui/PauseEndWatch.java` | Redraws a screen that shows the person's download pause (contract §45.3) when the pause ends while the screen is in front, so it offers Pause again instead of a Resume that no longer applies: at the pause's end (a timer, which runs on … |
| `ui/PausePicker.java` | The person's download pause (contract §45.3), shared by the status screen and the store: pick 1 hour, 1 day, 3 days or 7 days, as far as the setting's longest pause allows. |
| `ui/SigninActivity.java` | Sign in with a MyDM account (`android.user_signin@1`; PLAN.md, "User sign-in on enrolled devices and kiosk hardening"). |
| `ui/StatusActivity.java` | The agent's home screen (PLAN.md, "Optional settings view and app store"): whether the device meets the organization's policy, when it last synced, each setting's state, and this device's details, with "Sync now" and "App store" when the … |
| `ui/StoreActivity.java` | The app store (PLAN.md, "App lifecycle and internal app store": full-screen store): every app the merged policy makes AVAILABLE, installed or not, with a search box, state filters with counts, categories (`mdm.category`) and a list that … |
| `ui/StoreLauncher.java` | "MyDM Store" in the phone's launcher: the manifest's activity alias `StoreLauncher` for `StoreActivity`. |
| `ui/SyncActivity.java` | My settings (`android.user_sync@1`; docs/design/user-settings-sync.md, "Android"): the person's synced git logins, `gh`/`glab` tokens and environment variables, to view and copy. |
| `ui/Ui.java` | Shared Material 3 building blocks for the agent's screens: cards, section headers, buttons, state chips and the status badge, all with Material Symbols icons. |
| `ui/UnlockActivity.java` | Offline unlock screen (PLAN.md, "Offline unlock with a device-unique code"; contract unlock@1). |
| `ui/WebAppActivity.java` | One web app of `android.web_app@1` in its own task (contract §28.4): a Custom Tab of the default browser, or a web view kept to the app's addresses. |
| `ui/WorkProfileSetupActivity.java` | Work profile setup on a personal phone (docs/design/android-management-modes.md, "Build spec: work profiles"; contract §31). |
<!-- modules:end -->
