// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Whether an app's APK runs on this device's processor (PLAN.md, "App catalog": packages for
 * another CPU). Mirrors {@code mdm_core::arch::android_runs_on}: the server writes the APK's
 * native code ABIs into {@code android.applications@1} as {@code mdm.abis} when it publishes the
 * policy; an APK without native code (no list, or an empty one) runs everywhere, and ABI names
 * this build doesn't know are ignored. A device runs an APK when one of its ABIs is in
 * {@code Build.SUPPORTED_ABIS}, which also lists the 32-bit ABIs a 64-bit device runs.
 */
public final class Abis {
    private Abis() {}

    /** The ABIs an APK can carry native code for. */
    public static final List<String> KNOWN = Arrays.asList("arm64-v8a", "armeabi-v7a", "armeabi", "x86_64", "x86", "riscv64");

    /** {@code mdm.abis} of a setting value; empty when there is none. */
    public static List<String> of(JSONObject value) {
        List<String> out = new ArrayList<>();
        JSONObject mdm = value == null ? null : value.optJSONObject("mdm");
        JSONArray a = mdm == null ? null : mdm.optJSONArray("abis");
        for (int i = 0; a != null && i < a.length(); i++) {
            String s = a.optString(i, "");
            if (!s.isEmpty()) out.add(s);
        }
        return out;
    }

    /** Whether an APK with {@code apk} ABIs runs on a device supporting {@code device} ABIs. */
    public static boolean runsOn(String[] device, List<String> apk) {
        List<String> known = new ArrayList<>();
        for (String a : apk) if (KNOWN.contains(a)) known.add(a);
        if (known.isEmpty() || device == null || device.length == 0) return true;
        for (String a : known) if (Arrays.asList(device).contains(a)) return true;
        return false;
    }

    /** Why the app doesn't run here, for its report; null when it does. */
    public static String mismatch(String[] device, JSONObject value) {
        List<String> apk = of(value);
        if (runsOn(device, apk)) return null;
        return "built for " + String.join(", ", apk) + "; this device's processor runs " + String.join(", ", device);
    }
}
