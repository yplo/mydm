// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONObject;

/**
 * What a policy does with an app that is there in another version than it names, or not at all
 * (docs/design/app-version-choices.md, contract §81): the fields of {@code mdm} in
 * {@code android.applications@1}, with the same defaults as the server ({@code mdm_core::app_choices}).
 */
public final class AppChoices {
    /** What to do with the version that is there. */
    public enum Step {
        /** Nothing to install: the version is right, or no version is named. */
        RIGHT,
        /** The policy's version goes over the older one. */
        UPDATE,
        /** The older version stays until a person updates it in the App Store. */
        PEOPLE_UPDATE,
        /** The newer version stays. */
        KEEP,
        /** The app is uninstalled with its data, then installed in the policy's version. */
        GO_BACK
    }

    private AppChoices() {
    }

    /** "Do nothing" where the app isn't there: the App Store doesn't show it on such a device. */
    public static boolean hiddenWhenMissing(JSONObject v) {
        return available(v) && "nothing".equals(of(v, "when_missing"));
    }

    /** Whether an older version waits for people. "Force now" ({@code mdm.critical}) wins over it. */
    public static boolean peopleUpdate(JSONObject v) {
        JSONObject mdm = v.optJSONObject("mdm");
        if (mdm != null && mdm.optBoolean("critical", false)) return false;
        String older = of(v, "when_older");
        if ("offer".equals(older)) return true;
        return !"update".equals(older) && available(v) && !hiddenWhenMissing(v);
    }

    /**
     * An app the policy installs by itself ({@code installsByItself}) whose version {@code have}
     * waits for the person to update it: listed as an optional app with an update and counted by
     * Install all updates ({@code StoreApp.policy_update}, contract §85). Not installed ({@code have}
     * below 0): nothing to update.
     */
    public static boolean policyUpdate(JSONObject v, long have, boolean installsByItself) {
        return installsByItself && have >= 0 && step(v, have) == Step.PEOPLE_UPDATE;
    }

    /** Only with an admin's confirmation that the app's data is deleted. */
    public static boolean goesBack(JSONObject v) {
        JSONObject mdm = v.optJSONObject("mdm");
        return mdm != null && "restore".equals(mdm.optString("when_newer", ""))
                && Boolean.TRUE.equals(mdm.opt("downgrade_deletes_data"));
    }

    /** What to do with version {@code have} of an app that is installed. */
    public static Step step(JSONObject v, long have) {
        JSONObject mdm = v.optJSONObject("mdm");
        long named = mdm == null ? 0 : mdm.optLong("versionCode", 0);
        // An app below the lowest version the policy accepts is updated. Only a choice to leave that to
        // people wins: the server names the version of an uploaded app as its lowest one too.
        long least = available(v) ? 0 : v.optLong("minimumVersionCode", 0);
        if (have < least && !peopleUpdate(v)) return Step.UPDATE;
        if (named <= 0 || have == named) return Step.RIGHT;
        if (have > named) return goesBack(v) && named >= least ? Step.GO_BACK : Step.KEEP;
        return peopleUpdate(v) ? Step.PEOPLE_UPDATE : Step.UPDATE;
    }

    private static boolean available(JSONObject v) {
        String type = v.optString("installType", "INSTALL_TYPE_UNSPECIFIED");
        return "AVAILABLE".equals(type) || "INSTALL_TYPE_UNSPECIFIED".equals(type);
    }

    private static String of(JSONObject v, String field) {
        JSONObject mdm = v.optJSONObject("mdm");
        return mdm == null ? "" : mdm.optString(field, "");
    }
}
