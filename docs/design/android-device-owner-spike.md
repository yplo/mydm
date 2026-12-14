# Android device owner spike: release, reset token and background limits

Phase 0 spike of [`PLAN.md`](../../PLAN.md) ("`clearDeviceOwnerApp`, `resetPasswordWithToken` and foreground-service time limits on current Android versions"), run 14 Dec 2026. The open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).

<!-- toc:begin -->
**Contents**

- [Why](#why)
- [How it was tested](#how-it-was-tested)
- [Results](#results)
- [Found and fixed](#found-and-fixed)
<!-- toc:end -->

## Why

Three things the Android agent depends on could break on a newer Android release:

- **Release** (the design's default unenroll mode, [unenrollment](unenrollment-user-requests-and-remote-unenroll.md)) gives up device owner with `DevicePolicyManager.clearDeviceOwnerApp`, deprecated since Android 8. If a release stops honouring it, the only way out of management is a factory reset.
- **Offline unlock and remote passcode reset** ([remote unlock and password reset](remote-unlock-and-password-reset.md)) clear a forgotten passcode with `resetPasswordWithToken`, which works only once the token is active (after the person unlocked once with the passcode).
- **Push** ([MQTT](messaging-and-push-mqtt.md)) keeps its connection in a foreground service of type `systemExempted`, and the sync runs as a JobScheduler job. Android 15 put time limits on some foreground service types and Android 16 put a runtime quota on jobs.

## How it was tested

`android/scripts/dpm-spike-emulator-test.py` against a branch lab server (`server/deploy/labs/dpmspike.env`, `sh server/deploy/lab.sh up dpmspike` with a ready image). For each system image it makes an AVD of its own, boots it headless, sets a PIN, makes the agent device owner with `dpm set-device-owner`, enrolls over HTTPS with the lab root pinned, and checks:

1. the agent's standby bucket (`am get-standby-bucket`: 5 is EXEMPTED, 10 ACTIVE; neither limits jobs or alarms);
2. the push service in the foreground with type `systemExempted` (`0x400` in `dumpsys activity services`), and still there after three minutes of forced Doze (`dumpsys deviceidle force-idle`);
3. the periodic sync job scheduled, and a forced run (`cmd jobscheduler run -f`) checking in;
4. the reset token escrowed, a reset refused before the first unlock, and carried out after one;
5. a server `unenroll`: device owner given up, a policy restriction gone, the app and a file in Downloads still there, the device retired.

## Results

Every check passed on all three releases (14 Dec 2026, Google APIs x86_64 emulator images):

| Check | Android 15 (API 35, AE3A.240806.043) | Android 16 (API 36, BE2A.250530.026.F3) | Android 17 (API 37, CE2A.260420.051.A3) |
| --- | --- | --- | --- |
| Standby bucket | 10 (ACTIVE) | 5 (EXEMPTED) | 5 (EXEMPTED) |
| Push service in the foreground, `systemExempted` | yes | yes | yes |
| Still in the foreground after 3 minutes of forced Doze | yes | yes | yes |
| Periodic sync job runs and checks in | yes | yes | yes |
| Reset token escrowed, refused before the first unlock, works after one | yes | yes | yes |
| `clearDeviceOwnerApp` on unenroll, restriction gone, app and files kept | yes | yes | yes |

What this means:

- **Release keeps working.** `clearDeviceOwnerApp` is deprecated but still honoured on Android 17; no fallback is needed. If a later release refuses it, the agent can still undo its settings, and the remaining way out is a factory reset (the wipe command).
- **The reset token behaves as designed.** It needs one unlock with the passcode after it is set, so the agent sets it at enrollment and the status screen says so until then (the existing behaviour).
- **No foreground-service or job limit touches the agent.** The Android 15 time limits apply only to the `dataSync` and `mediaProcessing` types; `systemExempted` is not limited, and a device owner is exempt from standby buckets (Android 15 reported ACTIVE right after setup, which has no limits either). Android 16's job runtime quota did not stop the periodic sync. Nothing to change; check again when Android 18 images appear.

## Found and fixed

- **A server `unenroll` on a fully managed phone answered `unsupported`.** Only an offline code released a phone. `DpcBackend.runCommand` now acks it `done` and, after the acks, `DpcBackend.release()` undoes every setting the agent made (the same undo as a policy that holds no settings), ends lost mode, clears the reset token and the agent's state and calls `clearDeviceOwnerApp`. Apps and the person's data stay; the app stays installed, since only the person can remove it once it is no longer device owner. The offline release (`UnlockActivity`) uses the same method, so it now undoes settings first too. Work-profile phones are unchanged (unenroll removes the work profile).
