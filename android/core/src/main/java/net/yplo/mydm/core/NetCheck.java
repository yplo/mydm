// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

import com.github.openjson.JSONArray;
import com.github.openjson.JSONObject;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * The network troubleshooter's rules (docs/design/network-troubleshooter.md), the twin of
 * {@code mdm_core::netcheck}: the setting {@code mdm.network_recovery@1} with its defaults (every
 * step on, owner 21 Dec 2026), which steps may run for which trigger, when an automatic run is due,
 * and which of MyDM's own settings each step relaxes. Only settings the agent applied from the
 * signed policy are ever relaxed, through their own undo.
 */
public final class NetCheck {
    public static final String SETTING_NAME = "mdm.network_recovery";

    /** The ladder, narrow to broad (the wire names of {@code mdm_core::netcheck::Step}). */
    public static final List<String> LADDER = Collections.unmodifiableList(Arrays.asList(
            "reapply", "clock", "proxy", "name_resolution", "routes_vpn", "firewall", "network_hardening"));

    public static final String AUTOMATIC = "automatic", PERSON = "person", COMMAND = "command", OFFLINE_CODE = "offline_code";

    public final boolean enabled;
    public final int afterMinutes;
    public final int minIntervalMinutes;
    public final boolean askPerson;
    public final int askTimeoutMinutes;
    public final int maxRelaxMinutes;
    public final boolean report;
    private final Set<String> steps = new LinkedHashSet<>();
    /** Null: every step. */
    private final Set<String> offlineCodeSteps;

    private NetCheck(JSONObject v) {
        enabled = v.optBoolean("enabled", true);
        afterMinutes = v.optInt("after_minutes", 60);
        minIntervalMinutes = v.optInt("min_interval_minutes", 30);
        askPerson = v.optBoolean("ask_person", true);
        askTimeoutMinutes = v.optInt("ask_timeout_minutes", 15);
        maxRelaxMinutes = v.optInt("max_relax_minutes", 120);
        report = v.optBoolean("report", true);
        JSONObject s = v.optJSONObject("steps");
        for (String step : LADDER) {
            if (s == null || s.optBoolean(step, true)) steps.add(step);
        }
        JSONArray o = v.optJSONArray("offline_code_steps");
        if (o == null) {
            offlineCodeSteps = null;
        } else {
            offlineCodeSteps = new LinkedHashSet<>();
            for (int i = 0; i < o.length(); i++) offlineCodeSteps.add(o.optString(i));
        }
    }

    /** The setting's value, or the defaults when the policy has none. */
    public static NetCheck from(JSONObject v) {
        return new NetCheck(v == null ? new JSONObject() : v);
    }

    /** Whether {@code step} may run for a run started by {@code trigger}. */
    public boolean mayRun(String step, String trigger) {
        if (!LADDER.contains(step)) return false;
        switch (trigger) {
            case OFFLINE_CODE:
                return offlineCodeSteps == null || offlineCodeSteps.contains(step);
            case AUTOMATIC:
                return enabled && steps.contains(step);
            case PERSON:
            case COMMAND:
                return steps.contains(step);
            default:
                return false;
        }
    }

    /** Steps the person is asked about first. */
    public static boolean asksPerson(String step) {
        return "firewall".equals(step) || "network_hardening".equals(step);
    }

    /** Whether an automatic run is due (epoch seconds; a missing time counts as long ago). */
    public boolean automaticDue(long now, Long lastContact, Long lastRun) {
        if (!enabled) return false;
        boolean out = lastContact == null || now - lastContact >= afterMinutes * 60L;
        boolean rested = lastRun == null || now - lastRun >= minIntervalMinutes * 60L;
        return out && rested;
    }

    /** The step that relaxes a setting, or null (as {@code mdm_core::netcheck::step_for}). */
    public static String stepFor(String type, String id) {
        String name = type.contains("@") ? type.substring(0, type.indexOf('@')) : type;
        String i = id.toLowerCase(Locale.ROOT);
        switch (name) {
            case "mdm.server_access":
            case "mdm.network_recovery":
            case "mdm.agent_config":
            case "mdm.signed_time":
                return null;
            case "desktop.firewall":
            case "freebsd.pf":
                return "firewall";
            case "desktop.network":
            case "android.wifi":
                return "routes_vpn";
            default:
                break;
        }
        boolean windowsPolicy = name.equals("windows.group_policy") || name.equals("windows.admin_templates");
        if (windowsPolicy && i.contains("firewall")) return "firewall";
        boolean windowsValues = windowsPolicy || name.equals("windows.registry");
        if (windowsValues && (i.contains("dns") || i.contains("name-resolution"))) return "name_resolution";
        if ((windowsValues || name.equals("windows.security_policy"))
                && (i.contains("network") || i.contains("tls") || i.contains("smb") || i.contains("lanman"))) {
            return "network_hardening";
        }
        if ((name.equals("linux.sysctl") || name.equals("freebsd.sysctl")) && i.contains("net")) return "network_hardening";
        if (i.contains("proxy")) return "proxy";
        return null;
    }
}
