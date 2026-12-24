// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONObject;

/**
 * Android management modes and where a setting lands (docs/design/android-management-modes.md,
 * "Build spec: work profiles"; contract §31): fully managed, work profile on a personal device
 * (BYOD) and work profile on a company-owned device (COPE). Pure Java so the rules are tested on
 * the JVM; the app maps a {@link Target} to the DevicePolicyManager instance it acts on.
 */
public final class ManagementMode {
    private ManagementMode() {}

    public static final String FULLY_MANAGED = "fully_managed";
    public static final String BYOD = "byod_work_profile";
    public static final String COPE = "cope_work_profile";

    /** Where a setting is applied. */
    public enum Target {
        /** The whole device (fully managed: the agent is device owner). */
        DEVICE,
        /** The work profile (the agent is its profile owner). */
        PROFILE,
        /** The parent profile: the device lock, and on COPE the personal side. */
        PARENT,
        /** Not in this mode: reported {@code not_allowed}, which counts as compliant. */
        NOT_ALLOWED
    }

    /** A decision with the reason shown in the report when it is {@link Target#NOT_ALLOWED}. */
    public static final class Placement {
        public final Target target;
        public final String reason;

        Placement(Target target, String reason) {
            this.target = target;
            this.reason = reason;
        }

        static Placement at(Target t) {
            return new Placement(t, null);
        }

        static Placement no(String reason) {
            return new Placement(Target.NOT_ALLOWED, reason);
        }
    }

    /** Known mode, else fully managed (what enrollment assumed before modes existed). */
    public static String normalize(String mode) {
        if (BYOD.equals(mode) || COPE.equals(mode)) return mode;
        return FULLY_MANAGED;
    }

    public static boolean isWorkProfile(String mode) {
        String m = normalize(mode);
        return BYOD.equals(m) || COPE.equals(m);
    }

    /**
     * Where a setting of {@code type} (name without {@code @major}) with {@code scope} goes on a
     * device in {@code mode}. Types not listed follow the scope alone.
     */
    public static Placement place(String mode, String scope, String type) {
        return place(mode, scope, type, null);
    }

    /**
     * As {@link #place(String, String, String)}, for settings whose value decides too: {@code
     * android.wifi} reaches a personal phone only with {@code allowOnPersonalDevices}
     * (docs/design/android-work-profile-follow-ups.md, part 4).
     */
    public static Placement place(String mode, String scope, String type, Object value) {
        String m = normalize(mode);
        boolean byod = BYOD.equals(m);
        boolean cope = COPE.equals(m);
        if ("unknown".equals(scope) || scope == null) return Placement.no("unknown scope");
        if (FULLY_MANAGED.equals(m)) {
            if ("work_profile".equals(scope)) return Placement.no("no work profile on a fully managed device");
            if ("personal".equals(scope)) return Placement.no("no personal side on a fully managed device");
            if ("android.work_profile".equals(type)) return Placement.no("needs a work profile");
            return Placement.at(Target.DEVICE);
        }
        // Work-profile modes.
        if (type.startsWith("mdm.")) {
            // Location is never collected on a personal phone (docs/contracts/v1.md §42.1).
            if ("mdm.location".equals(type) && byod) return Placement.no("location is never collected on a personal phone");
            // The agent's own settings and checks: always where the agent runs.
            return "personal".equals(scope) ? Placement.no("agent settings apply to the work profile") : Placement.at(Target.PROFILE);
        }
        switch (type) {
            case "android.kiosk":
            case "android.kiosk_home":
            case "android.user_signin":
            case "android.branding":
                return Placement.no("only on fully managed devices");
            case "android.wifi":
                // A network added from the work profile is the whole phone's (Android has none for
                // work apps only), so a personal phone gets it only when the setting says so.
                if ("personal".equals(scope)) return Placement.no("Wi-Fi networks are added from the work profile: use scope device or work_profile");
                if (byod && !allowsPersonal(value)) return Placement.no("a Wi-Fi network from the work profile is usable by every app on the phone: allowOnPersonalDevices is off");
                return Placement.at(Target.PROFILE);
            case "android.time":
                // The clock is the whole phone's: its owner's on a personal phone.
                if (byod) return Placement.no("the clock of a personal phone stays with its owner");
                if ("personal".equals(scope)) return Placement.no("the clock is set from the work profile: use scope device or work_profile");
                return Placement.at(Target.PROFILE);
            case "android.system_update":
                // Device-wide by nature: only an organization-owned work profile may set it.
                if (byod) return Placement.no("system updates stay with the owner of a personal device");
                return "work_profile".equals(scope) ? Placement.no("system updates are device-wide: use scope device or personal") : Placement.at(Target.PARENT);
            default:
                break;
        }
        if (!"personal".equals(scope)) return Placement.at(Target.PROFILE);
        // personal scope: the parent profile.
        switch (type) {
            case "android.password":
            case "android.screen_lock":
                return Placement.at(Target.PARENT);
            case "android.restrictions":
                return cope ? Placement.at(Target.PARENT) : Placement.no("the personal side of a personal device is never managed");
            default:
                return Placement.no(byod ? "the personal side of a personal device is never managed"
                        : "not available for the personal side");
        }
    }

    private static boolean allowsPersonal(Object value) {
        return value instanceof com.github.openjson.JSONObject
                && ((com.github.openjson.JSONObject) value).optBoolean("allowOnPersonalDevices", false);
    }

    /**
     * Commands per mode: what the agent does with it. {@code "factory_reset"}, {@code
     * "remove_profile"}, {@code "run"} (the backend's normal handling) or {@code "not_allowed"}.
     */
    public static String command(String mode, String type) {
        String m = normalize(mode);
        boolean wp = isWorkProfile(m);
        switch (type) {
            case "wipe":
                return BYOD.equals(m) ? "remove_profile" : "factory_reset";
            case "remove_work_profile":
                return wp ? "remove_profile" : "not_allowed";
            case "unenroll":
                return wp ? "remove_profile" : "run";
            case "reboot":
            case "reset_password": // the passcode is the person's where they also use the phone (contract §40)
                return wp ? "not_allowed" : "run";
            default:
                return "run";
        }
    }

    /**
     * Privacy on a personal device (contract §31): drop what identifies the hardware or the
     * person's networks from inventory sections before they leave the phone. The server strips the
     * same fields again ({@code mdm_core::android_privacy}). Changes {@code sections} in place.
     */
    public static void stripInventory(String mode, JSONObject sections) {
        if (!BYOD.equals(normalize(mode))) return;
        JSONObject hw = sections.optJSONObject("hardware");
        if (hw != null) {
            hw.remove("serial");
            hw.remove("imeis");
            hw.remove("mac_addresses");
        }
        sections.remove("network");
        sections.remove(UsbAccess.SECTION); // what is plugged into a personal phone is its owner's
        sections.remove("games"); // what a person plays on their own phone is theirs
        // Roaming says the person is abroad (contract §45.4): only what waits is sent.
        JSONObject dl = sections.optJSONObject("downloads");
        if (dl != null) dl.remove("network");
    }
}
